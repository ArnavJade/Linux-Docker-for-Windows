//! End-to-end tests: start winlinux-dockerd on an ephemeral port and speak raw HTTP.
//! Need the pulled `alpine:3.20` image, so they are #[ignore]d for plain `cargo test`;
//! the Stage 5 gate runs them with `-- --ignored`.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Daemon {
    child: Child,
    addr: String,
    dir: std::path::PathBuf,
}

impl Daemon {
    fn start() -> Daemon {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        Self::start_in(std::env::temp_dir().join(format!(
            "wl-dockerd-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        )))
    }

    fn start_in(dir: std::path::PathBuf) -> Daemon {
        let mut child = Command::new(env!("CARGO_BIN_EXE_winlinux-dockerd"))
            .args(["--host", "tcp://127.0.0.1:0", "--pipe", "", "--state-dir"])
            .arg(&dir)
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn daemon");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let addr = line
            .trim()
            .strip_prefix("listening tcp://")
            .expect("listen line")
            .to_string();
        Daemon { child, addr, dir }
    }

    fn conn(&self) -> TcpStream {
        let s = TcpStream::connect(&self.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        s
    }

    /// One request on a fresh connection; returns (status, headers text, body bytes).
    fn req(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, String, Vec<u8>) {
        let b = body.map(|b| b.to_string()).unwrap_or_default();
        self.send(method, path, b.as_bytes())
    }

    fn send(&self, method: &str, path: &str, b: &[u8]) -> (u16, String, Vec<u8>) {
        let mut s = self.conn();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", b.len()).unwrap();
        s.write_all(b).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        split(&raw)
    }

    fn json(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        let (st, _, b) = self.req(method, path, body);
        (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    fn create(&self, body: Value) -> String {
        let (st, v) = self.json("POST", "/v1.45/containers/create", Some(&body));
        assert_eq!(st, 201, "{v}");
        v["Id"].as_str().unwrap().to_string()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().is_ok_and(|s| s.is_some()) {
            let _ = std::fs::remove_dir_all(&self.dir);
            return; // the test killed it
        }
        // Stop leftover containers (their winlinux children), then the daemon.
        let (_, v) = self.json("GET", "/containers/json?all=1", None);
        for c in v.as_array().into_iter().flatten() {
            let id = c["Id"].as_str().unwrap();
            self.req("DELETE", &format!("/containers/{id}?force=1"), None);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn split(raw: &[u8]) -> (u16, String, Vec<u8>) {
    let i = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header end");
    let head = String::from_utf8_lossy(&raw[..i]).into_owned();
    let st = head.split(' ').nth(1).unwrap().parse().unwrap();
    (st, head, raw[i + 4..].to_vec())
}

/// Demultiplexes docker stream frames into (stdout, stderr).
fn demux(mut b: &[u8]) -> (String, String) {
    let (mut o, mut e) = (Vec::new(), Vec::new());
    while b.len() >= 8 {
        let n = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
        assert!(b.len() >= 8 + n, "truncated frame");
        match b[0] {
            1 => o.extend_from_slice(&b[8..8 + n]),
            2 => e.extend_from_slice(&b[8..8 + n]),
            s => panic!("bad stream {s}"),
        }
        b = &b[8 + n..];
    }
    assert!(b.is_empty(), "trailing bytes");
    (String::from_utf8(o).unwrap(), String::from_utf8(e).unwrap())
}

const IMG: &str = "alpine:3.20";

#[test]
#[ignore = "needs alpine:3.20"]
fn ping_version_info_images() {
    let d = Daemon::start();
    let (st, head, body) = d.req("GET", "/_ping", None);
    assert_eq!((st, body.as_slice()), (200, &b"OK"[..]));
    assert!(head.contains("Api-Version: 1.45") && head.contains("Ostype: linux"));
    let (st, head, body) = d.req("HEAD", "/v1.45/_ping", None);
    assert!(st == 200 && body.is_empty() && head.contains("Content-Length: 2"));
    let (_, v) = d.json("GET", "/v1.24/version", None);
    assert_eq!(
        (
            v["ApiVersion"].as_str(),
            v["MinAPIVersion"].as_str(),
            v["Os"].as_str()
        ),
        (Some("1.45"), Some("1.24"), Some("linux"))
    );
    let (_, i) = d.json("GET", "/info", None);
    assert_eq!(
        (
            i["OSType"].as_str(),
            i["OperatingSystem"].as_str(),
            i["Driver"].as_str()
        ),
        (Some("linux"), Some("winlinux"), Some("winlinux-overlay"))
    );
    assert!(i["NCPU"].as_u64().unwrap() >= 1);
    let (_, imgs) = d.json("GET", "/images/json", None);
    assert!(
        imgs.as_array()
            .unwrap()
            .iter()
            .any(|x| x["RepoTags"][0] == IMG)
    );
    let (st, im) = d.json("GET", "/images/alpine:3.20/json", None);
    assert_eq!(
        (st, im["Os"].as_str(), im["Architecture"].as_str()),
        (200, Some("linux"), Some("amd64"))
    );
    assert_eq!(im["Config"]["Cmd"][0], "/bin/sh");
    let (st, m) = d.json("GET", "/images/nosuch:1/json", None);
    assert_eq!(
        (st, m["message"].as_str()),
        (404, Some("No such image: nosuch:1"))
    );
    assert_eq!(d.json("GET", "/nosuch", None).0, 404);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn create_start_wait_logs_inspect_delete() {
    let d = Daemon::start();
    let (st, m) = d.json(
        "POST",
        "/containers/create",
        Some(&json!({"Image": "nosuch:1"})),
    );
    assert_eq!(
        (st, m["message"].as_str()),
        (404, Some("No such image: nosuch:1"))
    );
    let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", "echo hi; echo err >&2; exit 3"], "Env": ["FOO=bar"]}));
    assert_eq!(id.len(), 64);
    let (_, c) = d.json("GET", &format!("/containers/{}/json", &id[..12]), None);
    assert_eq!(
        (
            c["State"]["Status"].as_str(),
            c["State"]["Running"].as_bool()
        ),
        (Some("created"), Some(false))
    );
    assert!(
        c["Config"]["Env"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "FOO=bar")
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    let (st, w) = d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!((st, w["StatusCode"].as_i64()), (200, Some(3)));
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(
        (
            c["State"]["Status"].as_str(),
            c["State"]["ExitCode"].as_i64()
        ),
        (Some("exited"), Some(3))
    );
    assert!(c["State"]["StartedAt"].as_str().unwrap().starts_with("20"));
    let (_, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/logs?stdout=1&stderr=1"),
        None,
    );
    assert_eq!(demux(&b), ("hi\n".into(), "err\n".into()));
    let (_, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/logs?stdout=1&timestamps=1"),
        None,
    );
    let (o, _) = demux(&b);
    assert!(o.starts_with("20") && o.ends_with(" hi\n"), "{o:?}");
    let (_, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/logs?stderr=1&tail=1"),
        None,
    );
    assert_eq!(demux(&b), ("".into(), "err\n".into()));
    for (when, out) in [
        ("since=1.5", "hi\n"),
        ("until=1.5", ""),
        ("since=99999999999", ""),
    ] {
        let path = format!("/containers/{id}/logs?stdout=1&{when}");
        assert_eq!(demux(&d.req("GET", &path, None).2).0, out, "{when}");
    }
    let path = format!("/containers/{id}/logs?stdout=1&since=today");
    assert_eq!(d.req("GET", &path, None).0, 400);
    let (_, l) = d.json("GET", "/containers/json?all=1", None);
    assert_eq!(l[0]["Id"].as_str(), Some(id.as_str()));
    assert_eq!(
        d.json("GET", "/containers/json", None)
            .1
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // name conflict and removal
    let n = d.create(json!({"Image": IMG, "Cmd": ["true"]}));
    let (st, _) = d.json(
        "POST",
        "/containers/create?name=dup",
        Some(&json!({"Image": IMG, "Cmd": ["true"]})),
    );
    assert_eq!(st, 201);
    let (st, m) = d.json(
        "POST",
        "/containers/create?name=dup",
        Some(&json!({"Image": IMG, "Cmd": ["true"]})),
    );
    assert_eq!(st, 409, "{m}");
    assert_eq!(d.req("DELETE", &format!("/containers/{n}"), None).0, 204);
    assert_eq!(d.req("DELETE", &format!("/containers/{id}"), None).0, 204);
    assert_eq!(
        d.json("GET", &format!("/containers/{id}/json"), None).0,
        404
    );
    let (_, m) = d.json("GET", "/containers/zzz/json", None);
    assert_eq!(m["message"], "No such container: zzz");
}

#[test]
#[ignore = "needs alpine:3.20"]
fn hijacked_attach_with_stdin() {
    let d = Daemon::start();
    let id = d.create(json!({"Image": IMG, "Cmd": ["cat"], "OpenStdin": true, "AttachStdin": true, "AttachStdout": true}));
    let mut s = d.conn();
    write!(s, "POST /v1.45/containers/{id}/attach?stream=1&stdin=1&stdout=1&stderr=1 HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n").unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        head += &l;
        if l == "\r\n" {
            break;
        }
    }
    assert_eq!(
        head,
        "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n"
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    s.write_all(b"hello\n").unwrap();
    let mut f = [0u8; 8 + 6];
    r.read_exact(&mut f).unwrap();
    assert_eq!(&f[..8], &[1, 0, 0, 0, 0, 0, 0, 6]);
    assert_eq!(&f[8..], b"hello\n");
    s.shutdown(Shutdown::Write).unwrap(); // half-close = stdin EOF -> cat exits 0
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    let (_, w) = d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!(w["StatusCode"].as_i64(), Some(0));
}

#[test]
#[ignore = "needs alpine:3.20"]
fn kill_stop_remove_running() {
    let d = Daemon::start();
    let mk = || {
        let id = d.create(json!({"Image": IMG, "Cmd": ["sleep", "100"]}));
        assert_eq!(
            d.req("POST", &format!("/containers/{id}/start"), None).0,
            204
        );
        assert_eq!(
            d.req("POST", &format!("/containers/{id}/start"), None).0,
            304
        );
        id
    };
    let id = mk();
    assert_eq!(
        d.json("GET", "/containers/json", None)
            .1
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(d.req("DELETE", &format!("/containers/{id}"), None).0, 409);
    let t = Instant::now();
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/kill"), None).0,
        204
    );
    let (_, w) = d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!(w["StatusCode"].as_i64(), Some(137));
    assert!(t.elapsed() < Duration::from_secs(20));
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/kill"), None).0,
        409
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/stop"), None).0,
        304
    );
    // stop: sleep is init and ignores SIGTERM (Linux pid-1 rule) -> killed after t=1
    let id = mk();
    let t = Instant::now();
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/stop?t=1"), None).0,
        204
    );
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(c["State"]["Running"].as_bool(), Some(false));
    // a shell with a TERM trap stops promptly and gracefully
    let tid = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", "trap 'exit 7' TERM; echo ready; while :; do sleep 0.1; done"]}));
    assert_eq!(
        d.req("POST", &format!("/containers/{tid}/start"), None).0,
        204
    );
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        d.req("POST", &format!("/containers/{tid}/stop?t=20"), None)
            .0,
        204
    );
    let (_, c) = d.json("GET", &format!("/containers/{tid}/json"), None);
    assert_eq!(c["State"]["ExitCode"].as_i64(), Some(7));
    let id = mk();
    assert_eq!(
        d.req("DELETE", &format!("/containers/{id}?force=1"), None)
            .0,
        204
    );
    assert_eq!(
        d.json("GET", &format!("/containers/{id}/json"), None).0,
        404
    );
}

#[test]
#[ignore = "needs alpine:3.20"]
fn autoremove_follow_logs_and_entrypoint() {
    let d = Daemon::start();
    let id = d.create(json!({"Image": IMG, "Entrypoint": ["echo", "ep"], "Cmd": ["x"], "HostConfig": {"AutoRemove": true}}));
    let mut s = d.conn();
    write!(s, "POST /containers/{id}/wait?condition=removed HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let (st, _, b) = split(&raw);
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&b).unwrap()["StatusCode"],
        0
    );
    assert_eq!(
        d.json("GET", &format!("/containers/{id}/json"), None).0,
        404
    );
    // follow a live container
    let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", "echo one; sleep 1; echo two"]}));
    d.req("POST", &format!("/containers/{id}/start"), None);
    let (_, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/logs?stdout=1&follow=1"),
        None,
    );
    assert_eq!(demux(&b).0, "one\ntwo\n");
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(c["Config"]["Entrypoint"], json!([]));
}

#[test]
#[ignore = "needs alpine:3.20"]
fn volumes_keep_linux_metadata_and_tmpfs_is_fresh() {
    let d = Daemon::start();
    let run = |cfg: Value| {
        let id = d.create(cfg);
        d.req("POST", &format!("/containers/{id}/start"), None);
        d.req("POST", &format!("/containers/{id}/wait"), None);
        let (_, _, b) = d.req(
            "GET",
            &format!("/containers/{id}/logs?stdout=1&stderr=1"),
            None,
        );
        (id, demux(&b).0)
    };
    let vol = format!("wlvol-meta-{}", std::process::id());
    let hc = json!({"Binds": [format!("{vol}:/etc/apk")], "Tmpfs": {"/run": "mode=700"}});
    let sh = |c: &str| json!({"Image": IMG, "Cmd": ["sh", "-c", c], "HostConfig": hc});
    // seeded from the image; owner, mode, link survive the container
    let (_, o) = run(sh(
        "cd /etc/apk; test -d keys && chown 70:71 world && chmod 600 world && ln -s world L; echo $?",
    ));
    assert_eq!(o, "0\n");
    let (id, o) = run(sh(
        "stat -c '%u:%g %a' -L /etc/apk/L; stat -c %a /run; ls -A /run; touch /run/x",
    ));
    assert_eq!(o, "70:71 600\n700\n");
    d.req("POST", &format!("/containers/{id}/start"), None);
    d.req("POST", &format!("/containers/{id}/wait"), None);
    let (_, _, b) = d.req("GET", &format!("/containers/{id}/logs?stdout=1"), None);
    assert_eq!(
        demux(&b).0,
        "70:71 600\n700\n".repeat(2),
        "tmpfs is empty again"
    );
    // `:ro` can be read (a `docker exec` has the same rights), also while another
    // container writes; a limited tmpfs is full at its size
    let hc = json!({"Binds": [format!("{vol}:/v:ro")], "StorageOpt": {"size": "50m"},
        "Mounts": [{"Type": "tmpfs", "Target": "/t", "TmpfsOptions": {"SizeBytes": 65536}}]});
    let id = d.create(json!({"Image": IMG, "Cmd": ["sleep", "60"], "HostConfig": hc}));
    d.req("POST", &format!("/containers/{id}/start"), None);
    run(sh("echo later > /etc/apk/new"));
    let script = "cat /v/new; touch /v/x; dd if=/dev/zero of=/t/f bs=4k; stat -c %s /t/f; df -m / | tail -1 | awk '{print $2}'";
    let (_, x) = d.json(
        "POST",
        &format!("/containers/{id}/exec"),
        Some(&json!({"AttachStdout": true, "AttachStderr": true, "Cmd": ["sh", "-c", script]})),
    );
    let x = x["Id"].as_str().unwrap();
    let (_, _, b) = d.req("POST", &format!("/exec/{x}/start"), Some(&json!({})));
    let (out, e) = demux(&b);
    assert_eq!(out, "later\n65536\n50\n", "{e}");
    assert!(
        e.contains("Read-only file system") && e.contains("No space left"),
        "{e}"
    );
    d.req("POST", &format!("/containers/{id}/kill"), None);
    d.req("POST", &format!("/containers/{id}/wait"), None);
    // anonymous volume: listed, kept by a plain rm, gone with rm -v
    let anon = || {
        let id = d.create(json!({"Image": IMG, "Cmd": ["true"], "Volumes": {"/scratch": {}}}));
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        assert_eq!(c["Mounts"][0]["Destination"], "/scratch");
        (id, c["Mounts"][0]["Name"].as_str().unwrap().to_string())
    };
    for (query, left) in [("", 200), ("?v=1", 404)] {
        let (id, name) = anon();
        d.req("DELETE", &format!("/containers/{id}{query}"), None);
        assert_eq!(d.req("GET", &format!("/volumes/{name}"), None).0, left);
        d.req("DELETE", &format!("/volumes/{name}"), None);
    }
    assert_eq!(d.req("DELETE", &format!("/volumes/{vol}"), None).0, 409);
    let (_, all) = d.json("GET", "/containers/json?all=1", None);
    for c in all.as_array().unwrap() {
        d.req(
            "DELETE",
            &format!("/containers/{}", c["Id"].as_str().unwrap()),
            None,
        );
    }
    assert_eq!(d.req("DELETE", &format!("/volumes/{vol}"), None).0, 204);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn restart_policies_after_a_daemon_restart() {
    let mut d = Daemon::start();
    let mk = |policy: &str, stop: bool| {
        let id = d.create(json!({"Image": IMG, "Cmd": ["sleep", "60"], "HostConfig": {"RestartPolicy": {"Name": policy}}}));
        d.req("POST", &format!("/containers/{id}/start"), None);
        if stop {
            d.req("POST", &format!("/containers/{id}/stop?t=0"), None);
        }
        id
    };
    let ids = [
        (mk("no", false), "exited"),
        (mk("unless-stopped", false), "running"),
        (mk("unless-stopped", true), "exited"),
        (mk("always", true), "running"),
        (mk("on-failure", false), "running"),
        (
            d.create(json!({"Image": IMG, "HostConfig": {"RestartPolicy": {"Name": "always"}}})),
            "created", // never started
        ),
    ];
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    let dir = d.dir.clone();
    std::mem::forget(d); // keeps the state directory
    let d = Daemon::start_in(dir);
    std::thread::sleep(Duration::from_secs(3));
    for (k, (id, want)) in ids.iter().enumerate() {
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        let logs = format!("/containers/{id}/logs?stdout=1&stderr=1");
        let said = demux(&d.req("GET", &logs, None).2);
        let (n, code) = (&c["RestartCount"], &c["State"]["ExitCode"]);
        assert_eq!(
            c["State"]["Status"], *want,
            "container {k}: restarts {n}, exit {code}, {said:?}"
        );
    }
}

/// A tar of regular files.
fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        b.append_data(&mut h, name, *data).unwrap();
    }
    b.into_inner().unwrap()
}

/// Builds; returns the text of the output and the error or the image id.
fn build(d: &Daemon, query: &str, files: &[(&str, &[u8])]) -> (String, Result<String, String>) {
    let (st, _, b) = d.send("POST", &format!("/v1.45/build?{query}"), &tar_of(files));
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    let (mut text, mut end) = (String::new(), Err("no result".to_string()));
    for l in String::from_utf8(b).unwrap().lines() {
        let v: Value = serde_json::from_str(l).unwrap();
        text += v["stream"].as_str().unwrap_or("");
        if let Some(e) = v["error"].as_str() {
            end = Err(e.into());
        } else if let Some(id) = v["aux"]["ID"].as_str() {
            end = Ok(id.into());
        }
    }
    (text, end)
}

/// Runs a container of `image` to its end; returns its output.
fn output(d: &Daemon, image: &str, cmd: &[&str]) -> String {
    let id = d.create(json!({"Image": image, "Cmd": cmd}));
    d.req("POST", &format!("/containers/{id}/start"), None);
    d.req("POST", &format!("/containers/{id}/wait"), None);
    let (_, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/logs?stdout=1&stderr=1"),
        None,
    );
    d.req("DELETE", &format!("/containers/{id}"), None);
    let (o, e) = demux(&b);
    o + &e
}

#[test]
#[ignore = "needs alpine:3.20"]
fn build_multi_stage_with_cache() {
    let d = Daemon::start();
    let tag = format!("wlbuild{}", std::process::id());
    let inner = tar_of(&[("in/x", b"packed")]);
    let file = r#"ARG BASE=alpine:3.20
FROM $BASE AS one
ARG WHO=nobody
LABEL run=RUN
ENV GREETING="hello $WHO"
WORKDIR /w
COPY *.txt sub/ ./
ADD t.tar /t/
RUN echo "$GREETING $(cat a.txt b.txt c /t/in/x)" > out \
    && chown 5:6 out && ln -s out L && rm /etc/motd
FROM alpine:3.20
COPY --from=one --chown=nobody:nogroup /w /copied
COPY --from=one /w/L /bin/tool.sh
RUN test ! -e /w && test -e /etc/motd
COPY --exclude=c sub /none
COPY --parents --exclude=*.tar sub/* /some/
RUN test -d /none && test ! -e /none/c && test -e /some/sub/c
EXPOSE 80
USER nobody
CMD ["sh", "-c", "id -u; cat /copied/L /bin/tool.sh; stat -c '%u:%g %N' /copied/L; ls /copied"]
"#
    // of this run only: a run that failed leaves its steps in the cache
    .replace("run=RUN", &format!("run={tag}"));
    let files = |a: &'static [u8]| {
        vec![
            ("Dockerfile", file.as_bytes()),
            ("a.txt", a),
            ("b.txt", b"B"),
            ("sub/c", b"C"),
            ("t.tar", &inner[..]),
        ]
    };
    let q = format!("t={tag}:1&t={tag}:2&buildargs=%7B%22WHO%22%3A%22you%22%7D&rm=1");
    let (text, id) = build(&d, &q, &files(b"A"));
    let id = id.unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert!(
        text.contains(&format!("Successfully tagged {tag}:2")),
        "{text}"
    );
    let want = "65534\nhello you A\nB\nC\npacked".replace("\nB\nC\n", "BC");
    let got = output(&d, &format!("{tag}:1"), &[]);
    assert_eq!(
        got,
        format!(
            "{want}\n{}\n65534:65533 '/copied/L' -> 'out'\nL\na.txt\nb.txt\nc\nout\n",
            &want[6..]
        )
    );
    // the same again comes from the cache and is the same image; a changed file is not
    let (text, again) = build(&d, &q, &files(b"A"));
    assert_eq!(again.unwrap(), id);
    assert!(!text.contains("Running in"), "{text}");
    let (text, other) = build(&d, &q, &files(b"Z"));
    assert_ne!(other.unwrap(), id, "{text}");
    let first = text.split("COPY *.txt").next().unwrap();
    assert!(first.contains("Using cache") && text.contains("Running in"));
    assert!(output(&d, &format!("{tag}:2"), &[]).contains("hello you ZBC"));
    // --target
    let (_, one) = build(&d, &format!("target=ONE&t={tag}:one"), &files(b"A"));
    assert!(output(&d, &one.unwrap(), &["cat", "/w/out"]).starts_with("hello nobody A"));
    // a step that fails: its code, no container left, no image
    let bad: &[(&str, &[u8])] = &[("Dockerfile", b"FROM alpine:3.20\nRUN echo oops; exit 3\n")];
    let (text, e) = build(&d, &format!("t={tag}:bad"), bad);
    assert!(text.contains("oops") && e.unwrap_err().ends_with("non-zero code: 3"));
    assert_eq!(
        d.req("GET", &format!("/images/{tag}:bad/json"), None).0,
        404
    );
    let (_, l) = d.json("GET", "/containers/json?all=1", None);
    assert_eq!(l, json!([]));
    for (f, why) in [
        ("FROM alpine:3.20\nCOPY nope /", "file does not exist"),
        ("FROM alpine:3.20\nCOPY sub /etc/passwd", "non-directory"),
        ("FROM alpine:3.20\nNOPE x", "unknown instruction"),
        ("FROM alpine:3.20\nRUN --security=insecure ls", "BuildKit"),
        (
            "FROM alpine:3.20\nRUN --mount=type=secret,id=s,required ls",
            "the client has no secret",
        ),
        ("RUN x", "no build stage"),
    ] {
        let (_, e) = build(&d, "", &[("Dockerfile", f.as_bytes()), ("sub/c", b"C")]);
        let e = e.unwrap_err();
        assert!(e.contains(why), "{f}: {e}");
    }
    for t in ["1", "2", "one"] {
        assert_eq!(d.req("DELETE", &format!("/images/{tag}:{t}"), None).0, 200);
    }
}

/// What people know as BuildKit's Dockerfile syntax.
#[test]
#[ignore = "needs alpine:3.20"]
fn build_heredocs_urls_and_mounts() {
    let d = Daemon::start();
    let tag = format!("wlsyntax{}", std::process::id());
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = web.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in web.incoming().flatten() {
            let mut l = String::new();
            let _ = BufReader::new(&s).read_line(&mut l);
            let (st, b) = if l.contains("gone") {
                ("404 No", "")
            } else {
                ("200 OK", "web")
            };
            let n = b.len();
            let _ = write!(
                s,
                "HTTP/1.1 {st}\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{b}"
            );
        }
    });
    let sum = "sha256:2e0ce5bb4a80bc07eab87bd4b32d2fd6b7a7c7a5e7d6e7c4b5d1e0a4c1f6a7b8";
    let id = std::process::id();
    let file = format!(
        r#"FROM alpine:3.20 AS lib
RUN echo lib > /lib.txt
FROM alpine:3.20
ENV WHO=me
RUN <<EOF
echo "script $WHO" > /a
# a comment of the script

echo 'two' >> /a
EOF
RUN <<A cat > /b && cat <<-'B' >> /b
one $WHO
A
	quoted $WHO
	B
RUN <<EOF
#!/usr/bin/awk -f
BEGIN {{ print "by awk" > "/c" }}
EOF
COPY <<EOF <<"Q" /conf/
who=$WHO
EOF
who=$WHO
Q
COPY --chmod=755 <<EOF /bin/one
#!/bin/sh
echo ran
EOF
ADD http://127.0.0.1:{port}/dir/file.txt?x=1 /web/
ADD http://127.0.0.1:{port}/f /web/named
COPY [a-c]?.txt /m/
RUN --mount=type=cache,target=/cache,id=k{id} echo x >> /cache/n; wc -l < /cache/n > /n1
RUN --mount=type=cache,target=/cache,id=k{id} echo x >> /cache/n; wc -l < /cache/n > /n2
RUN --mount=from=lib,source=/lib.txt,target=/mnt/l --mount=type=bind,target=/ctx --mount=type=tmpfs,target=/tt cat /mnt/l /ctx/a1.txt > /l && touch /tt/x
"#
    );
    let files: &[(&str, &[u8])] = &[
        ("Dockerfile", file.as_bytes()),
        ("a1.txt", b"A1"),
        ("d1.txt", b"D1"),
    ];
    let (text, r) = build(&d, &format!("t={tag}"), files);
    r.unwrap_or_else(|e| panic!("{e}\n{text}"));
    let sh = "cat /a /b /c /conf/EOF /conf/Q; one; cat /web/file.txt /web/named; echo; \
              stat -c %a /web/named /conf/Q; ls /m; cat /n1 /n2 /l; echo; ls -A /tt; ls -d /cache /ctx";
    assert_eq!(
        output(&d, &tag, &["sh", "-c", sh]),
        "script me\ntwo\none me\nquoted $WHO\nby awk\nwho=me\nwho=$WHO\nran\nwebweb\n\
         600\n644\na1.txt\n1\n2\nlib\nA1\nls: /cache: No such file or directory\nls: /ctx: No such file or directory\n"
    );
    let (text, r) = build(&d, "", files);
    assert!(r.is_ok() && !text.contains("Running in"), "{text}");
    for (f, why) in [
        (format!("ADD http://127.0.0.1:{port}/gone /"), "404"),
        (
            format!("ADD --checksum={sum} http://127.0.0.1:{port}/f /"),
            "digest",
        ),
        (format!("ADD http://127.0.0.1:{port}/ /x/"), "filename"),
    ] {
        let f = format!("FROM alpine:3.20\n{f}");
        let e = build(&d, "", &[("Dockerfile", f.as_bytes())])
            .1
            .unwrap_err();
        assert!(e.contains(why), "{f}: {e}");
    }
    assert_eq!(d.req("DELETE", &format!("/images/{tag}"), None).0, 200);
}

#[test]
#[ignore = "needs alpine:3.20, pulls its arm64 image"]
fn build_for_arm64() {
    let d = Daemon::start();
    let tag = format!("wlarm{}", std::process::id());
    // a stage that runs here and one that runs under the interpreter
    let file = "FROM --platform=$BUILDPLATFORM alpine:3.20 AS here
ARG TARGETARCH
RUN echo $TARGETARCH $(uname -m) > /o
FROM alpine:3.20
ARG TARGETPLATFORM
COPY --from=here /o /o
RUN echo $TARGETPLATFORM $(uname -m) >> /o";
    let (text, id) = build(
        &d,
        &format!("t={tag}&platform=linux/arm64&nocache=1"),
        &[("Dockerfile", file.as_bytes())],
    );
    id.unwrap_or_else(|e| panic!("{e}\n{text}"));
    let (_, v) = d.json("GET", &format!("/images/{tag}/json"), None);
    assert_eq!(v["Architecture"], "arm64", "{v}");
    let out = output(&d, &tag, &["cat", "/o"]);
    assert_eq!(out, "arm64 x86_64\nlinux/arm64 aarch64\n");
    // `docker run --platform linux/arm64` finds the tag
    let body = json!({"Image": tag});
    let (st, v) = d.json(
        "POST",
        "/containers/create?platform=linux/arm64",
        Some(&body),
    );
    assert_eq!(st, 201, "{v}");
    let id = v["Id"].as_str().unwrap();
    d.req("DELETE", &format!("/containers/{id}"), None);
    assert_eq!(d.req("DELETE", &format!("/images/{tag}"), None).0, 200);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn images_move_by_id_save_load_commit() {
    let d = Daemon::start();
    let tag = format!("wlmove{}", std::process::id());
    let make = |v: &str| {
        let f = format!("FROM alpine:3.20\nRUN echo {v} > /version\nCMD [\"sleep\", \"60\"]");
        build(&d, &format!("t={tag}"), &[("Dockerfile", f.as_bytes())])
            .1
            .unwrap()
    };
    let version = |id: &str| {
        let (_, x) = d.json(
            "POST",
            &format!("/containers/{id}/exec"),
            Some(&json!({"Cmd": ["cat", "/version"], "AttachStdout": true})),
        );
        let x = x["Id"].as_str().unwrap().to_string();
        let (_, _, b) = d.req("POST", &format!("/exec/{x}/start"), Some(&json!({})));
        demux(&b).0
    };
    // the name moves to a new image under a running container
    let old = make("one");
    let c = d.create(json!({"Image": tag}));
    d.req("POST", &format!("/containers/{c}/start"), None);
    assert_eq!(version(&c), "one\n");
    let new = make("two");
    assert_ne!(old, new);
    assert_eq!(version(&c), "one\n", "a running container keeps its image");
    d.req("POST", &format!("/containers/{c}/restart?t=0"), None);
    assert_eq!(version(&c), "one\n", "also when started again");
    assert_eq!(output(&d, &tag, &["cat", "/version"]), "two\n");
    // commit: what the container wrote, not what winlinux puts into every container
    let x = json!({"Cmd": ["sh", "-c", "echo c > /new; rm /version; ln /new /new2"], "AttachStdout": true});
    let (_, x) = d.json("POST", &format!("/containers/{c}/exec"), Some(&x));
    let x = x["Id"].as_str().unwrap().to_string();
    d.req("POST", &format!("/exec/{x}/start"), Some(&json!({})));
    let q = format!("/commit?container={c}&repo={tag}&tag=c&changes=ENV%20A%3Db%0AWORKDIR%20/x");
    assert_eq!(d.req("POST", &q, None).0, 400, "WORKDIR changes files");
    let q = format!("/commit?container={c}&repo={tag}&tag=c&changes=ENV%20A%3Db");
    let (st, v) = d.json("POST", &q, None);
    assert_eq!(st, 201, "{v}");
    // export and import: the same files, without the image's settings
    let (st, _, tar) = d.req("GET", &format!("/containers/{c}/export"), None);
    assert_eq!(st, 200);
    let mut names = std::collections::HashMap::new();
    for e in tar::Archive::new(&tar[..]).entries().unwrap() {
        let e = e.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        assert!(names.insert(name, e.header().entry_type()).is_none());
    }
    assert_eq!(names["bin/busybox"], tar::EntryType::Regular);
    assert_eq!(names["new2"], tar::EntryType::Link);
    assert!(!names.contains_key("version") && !names.contains_key("etc/.wh.x"));
    let q = format!("fromSrc=-&repo={tag}&tag=imp&changes=ENV%20A%3Di&message=hi");
    let (st, _, b) = d.send("POST", &format!("/v1.45/images/create?{q}"), &tar);
    let b = String::from_utf8(b).unwrap();
    assert!(st == 200 && b.contains("sha256:"), "{b}");
    let sh = "cat /new2; stat -c %h /new; stat -c %u:%g /etc/shadow; echo $A; ls /version";
    assert_eq!(
        output(&d, &format!("{tag}:imp"), &["sh", "-c", sh]),
        "c\n2\n0:42\ni\nls: /version: No such file or directory\n"
    );
    let (_, h) = d.json("GET", &format!("/images/{tag}:imp/history"), None);
    assert!(
        h[0]["Comment"] == "hi" && h[0]["Size"].as_u64() > Some(1 << 20),
        "{h}"
    );
    let (st, _, b) = d.send("POST", "/v1.45/images/create?fromSrc=-", b"not a tar");
    assert_eq!(st, 500, "{}", String::from_utf8_lossy(&b));
    assert_eq!(d.req("DELETE", &format!("/images/{tag}:imp"), None).0, 200);
    let (_, v) = d.json("GET", &format!("/containers/{c}/changes"), None);
    let want = json!([{"Path": "/new", "Kind": 1}, {"Path": "/new2", "Kind": 1}, {"Path": "/version", "Kind": 2}]);
    assert_eq!(v, want);
    let sh = "cat /new2; stat -c %h /new; echo $A; ls /version";
    assert_eq!(
        output(&d, &format!("{tag}:c"), &["sh", "-c", sh]),
        "c\n2\nb\nls: /version: No such file or directory\n"
    );
    // the old image goes with its last container
    assert_eq!(d.req("DELETE", &format!("/images/{old}"), None).0, 409);
    d.req("DELETE", &format!("/containers/{c}?force=1"), None);
    assert_eq!(d.req("DELETE", &format!("/images/{old}"), None).0, 200);
    assert_eq!(d.req("GET", &format!("/images/{old}/json"), None).0, 404);
    // save, delete, load
    let (st, _, tar) = d.req(
        "GET",
        &format!("/images/get?names={tag}&names={tag}:c"),
        None,
    );
    assert_eq!(st, 200);
    for t in ["latest", "c"] {
        assert_eq!(d.req("DELETE", &format!("/images/{tag}:{t}"), None).0, 200);
    }
    assert_eq!(d.req("GET", &format!("/images/{tag}/json"), None).0, 404);
    let (st, _, b) = d.send("POST", "/v1.45/images/load?quiet=1", &tar);
    let b = String::from_utf8(b).unwrap();
    assert!(
        st == 200 && b.contains(&format!("Loaded image: {tag}:c")),
        "{b}"
    );
    assert_eq!(output(&d, &tag, &["cat", "/version"]), "two\n");
    assert_eq!(output(&d, &format!("{tag}:c"), &["cat", "/new"]), "c\n");
    let (st, _, _) = d.send("POST", "/v1.45/images/load", b"not a tar");
    assert_eq!(st, 500);
    for t in ["latest", "c"] {
        assert_eq!(d.req("DELETE", &format!("/images/{tag}:{t}"), None).0, 200);
    }
}

/// A registry with a token login that keeps what it gets in memory.
fn registry() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut kept = std::collections::HashMap::<String, Vec<u8>>::new();
        for s in l.incoming().flatten() {
            let mut r = BufReader::new(&s);
            let mut head = Vec::new();
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).unwrap_or(0) == 0 || l == "\r\n" {
                    break;
                }
                head.push(l.trim().to_string());
            }
            let Some((method, url)) = head.first().and_then(|h| h.split_once(' ')) else {
                continue;
            };
            let url = url.split(' ').next().unwrap();
            let find = |k: &str| {
                let mut h = head.iter().filter_map(|h| h.split_once(": "));
                h.find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v)
            };
            let mut body = vec![0; find("content-length").map_or(0, |n| n.parse().unwrap())];
            r.read_exact(&mut body).unwrap();
            let name = url.rsplit(['/', '=']).next().unwrap().to_string();
            let (mut st, mut more, mut out) = ("404 No", String::new(), Vec::new());
            if url.starts_with("/token") {
                let rw = url.to_lowercase().replace("%2c", ",").contains("pull,push");
                (st, out) = ("200 OK", format!(r#"{{"token":"t{}"}}"#, rw as u8).into());
            } else if find("authorization").is_none_or(|a| method != "GET" && a != "Bearer t1") {
                st = "401 No";
                more = format!(
                    "WWW-Authenticate: Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"x\"\r\n"
                );
            } else if method == "POST" {
                (st, more) = ("202 OK", "Location: /up/1?state=a\r\n".into());
            } else if method == "PUT" {
                assert!(url.contains("/manifests/") || url.starts_with("/up/1?state=a&digest="));
                kept.insert(name, body);
                st = "201 OK";
            } else if let Some(b) = kept.get(&name) {
                (st, out) = ("200 OK", b.clone());
            }
            let n = out.len();
            let _ = write!(
                &s,
                "HTTP/1.1 {st}\r\nContent-Length: {n}\r\nConnection: close\r\n{more}\r\n"
            );
            let _ = (&s).write_all(if method == "HEAD" { b"" } else { &out });
            // closing with bytes unread would reset the connection under the client's hands
            let _ = s.shutdown(std::net::Shutdown::Write);
            let _ = std::io::copy(&mut r, &mut std::io::sink());
        }
    });
    port
}

#[test]
#[ignore = "needs alpine:3.20"]
fn push_and_pull_again() {
    let d = Daemon::start();
    let repo = format!("127.0.0.1:{}/a/b", registry());
    let f = b"FROM alpine:3.20\nRUN echo pushed > /x && rm /etc/motd\nCMD cat /x";
    let (_, id) = build(&d, &format!("t={repo}:1"), &[("Dockerfile", f)]);
    id.unwrap();
    let push = |tag: &str| {
        let (st, _, b) = d.req("POST", &format!("/images/{repo}/push?tag={tag}"), None);
        (st, String::from_utf8(b).unwrap())
    };
    let (st, out) = push("1");
    assert!(st == 200 && !out.contains("error"), "{out}");
    assert_eq!(out.matches("\"Pushed\"").count(), 2, "{out}");
    assert!(out.contains("\"Digest\":\"sha256:"), "{out}");
    assert_eq!(push("1").1.matches("Layer already exists").count(), 2);
    assert_eq!(push("none").0, 404);
    assert_eq!(d.req("DELETE", &format!("/images/{repo}:1"), None).0, 200);
    let q = format!("/images/create?fromImage={repo}&tag=1");
    let (_, _, b) = d.req("POST", &q, None);
    assert!(!String::from_utf8(b).unwrap().contains("error"));
    let got = output(&d, &format!("{repo}:1"), &[]);
    assert_eq!(got, "pushed\n");
    let got = output(&d, &format!("{repo}:1"), &["ls", "/etc/motd"]);
    assert!(got.contains("No such file"), "{got}");
    assert_eq!(d.req("DELETE", &format!("/images/{repo}:1"), None).0, 200);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn containers_die_with_the_daemon() {
    let mut d = Daemon::start();
    let id = d.create(json!({"Image": IMG, "Cmd": ["sleep", "20"]}));
    d.req("POST", &format!("/containers/{id}/start"), None);
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    let pid = c["State"]["Pid"].as_u64().unwrap();
    // (not tasklist: it asks WMI, which opens every process to read its memory)
    let alive = || {
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let h = engine_vfs::peer::open(pid as u32, engine_vfs::peer::WAIT);
        // SAFETY: a live handle.
        h.is_some_and(|h| unsafe { WaitForSingleObject(h.0, 0) } == WAIT_TIMEOUT)
    };
    assert!(alive());
    d.child.kill().unwrap(); // as a crash: no chance to clean up
    d.child.wait().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(!alive(), "container outlived its daemon");
}

#[test]
#[ignore = "needs alpine:3.20"]
fn two_daemons_do_not_share_an_address() {
    let ds = [Daemon::start(), Daemon::start()];
    let ip = |d: &Daemon| {
        let id = d.create(json!({"Image": IMG, "Cmd": ["sleep", "30"]}));
        let r = d.req("POST", &format!("/containers/{id}/start"), None);
        assert_eq!(r.0, 204);
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        let ip = c["NetworkSettings"]["Networks"]["bridge"]["IPAddress"].clone();
        (id, ip.as_str().unwrap().to_string())
    };
    let [a, b] = [ip(&ds[0]), ip(&ds[1])];
    assert_ne!(a.1, b.1);
    for (d, (id, _)) in ds.iter().zip([a, b]) {
        std::thread::sleep(Duration::from_millis(500));
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        assert_eq!(c["State"]["Running"], true);
        d.req("DELETE", &format!("/containers/{id}?force=1"), None);
    }
}

#[test]
#[ignore = "needs alpine:3.20"]
fn pull_present_image_streams_json() {
    let d = Daemon::start();
    let (st, head, b) = d.req("POST", "/images/create?fromImage=alpine&tag=3.20", None);
    assert_eq!(st, 200);
    assert!(head.contains("application/json"));
    let text = String::from_utf8(b).unwrap();
    assert!(
        text.lines()
            .all(|l| serde_json::from_str::<Value>(l).is_ok()),
        "{text}"
    );
    assert!(
        text.contains("Status: Downloaded newer image for alpine:3.20"),
        "{text}"
    );
}

// ------------------------------------------------------------- stage 5b

/// Sends an upgrade request and returns the stream positioned after the 101 head.
fn hijack(d: &Daemon, path: &str, body: &Value) -> (TcpStream, BufReader<TcpStream>) {
    let mut s = d.conn();
    let b = body.to_string();
    write!(s, "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{b}", b.len()).unwrap();
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut head = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        head += &l;
        if l == "\r\n" {
            break;
        }
    }
    assert!(head.starts_with("HTTP/1.1 101 UPGRADED"), "{head}");
    (s, r)
}

fn run_sleeper(d: &Daemon, extra: Value) -> String {
    let mut b = json!({"Image": IMG, "Cmd": ["sleep", "100"]});
    for (k, v) in extra.as_object().into_iter().flatten() {
        b[k] = v.clone();
    }
    let id = d.create(b);
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    id
}

/// Waits for the "up" of a script that has set its traps: before that, a signal that pid 1
/// has no handler for is lost, on Linux as well.
fn is_up(d: &Daemon, id: &str) {
    let t = Instant::now();
    loop {
        let (_, _, b) = d.req("GET", &format!("/containers/{id}/logs?stdout=1"), None);
        if demux(&b).0.contains("up") {
            return;
        }
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "the script does not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
#[ignore = "needs alpine:3.20"]
fn networks_are_isolated() {
    let d = Daemon::start();
    for (n, internal) in [("wlfront", false), ("wlback", true)] {
        let b = json!({"Name": n, "Internal": internal});
        assert_eq!(d.json("POST", "/networks/create", Some(&b)).0, 201);
    }
    // each serves its name on 80, and one more port only on its own 127.0.0.1
    let up = |name: &str, nets: &[&str]| {
        let sh =
            format!("nc -lk -s 127.0.0.1 -p 81 -e echo private & nc -lk -p 80 -e echo {name}-here");
        let eps: serde_json::Map<_, _> = nets
            .iter()
            .map(|n| (n.to_string(), json!({"Aliases": [name]})))
            .collect();
        run_sleeper(
            &d,
            json!({"Cmd": ["sh", "-c", sh], "HostConfig": {"NetworkMode": nets[0]},
                "NetworkingConfig": {"EndpointsConfig": eps}}),
        )
    };
    let web = up("web", &["wlfront"]);
    let db = up("db", &["wlback"]);
    let app = up("app", &["wlfront", "wlback"]);
    let ip = |id: &str| {
        let (_, j) = d.json("GET", &format!("/containers/{id}/json"), None);
        let n = j["NetworkSettings"]["Networks"]
            .as_object()
            .unwrap()
            .clone();
        let e = n.values().next().unwrap();
        e["IPAddress"].as_str().unwrap().to_string()
    };
    // what `nc HOST PORT` prints in container `id`
    let ask = |id: &str, host: &str, port: u16| {
        let cmd = format!("nc -w 3 {host} {port} </dev/null 2>/dev/null");
        let b = json!({"Cmd": ["sh", "-c", cmd], "AttachStdout": true});
        let (_, v) = d.json("POST", &format!("/containers/{id}/exec"), Some(&b));
        let e = v["Id"].as_str().unwrap();
        let (_s, mut r) = hijack(&d, &format!("/exec/{e}/start"), &json!({}));
        let mut raw = Vec::new();
        r.read_to_end(&mut raw).unwrap();
        demux(&raw).0
    };
    for (id, port, want) in [
        (&web, 80, "web-here\n"),
        (&db, 80, "db-here\n"),
        (&app, 80, "app-here\n"),
        (&app, 81, "private\n"),
    ] {
        let t = std::time::Instant::now();
        while ask(id, "127.0.0.1", port) != want {
            assert!(t.elapsed().as_secs() < 20, "{want} is not up");
        }
    }
    // the shared one reaches both and both reach it, by name
    assert_eq!(ask(&app, "web", 80), "web-here\n");
    assert_eq!(ask(&app, "db", 80), "db-here\n");
    assert_eq!(ask(&web, "app", 80), "app-here\n");
    assert_eq!(ask(&db, "app", 80), "app-here\n");
    // the others do not reach each other, by name or address; 127.0.0.1 is private
    assert_eq!(ask(&web, "db", 80), "");
    assert_eq!(ask(&web, &ip(&db), 80), "");
    assert_eq!(ask(&db, &ip(&web), 80), "");
    assert_eq!(ask(&web, "app", 81), "");
    // connect and disconnect work on running containers
    let attach = |what: &str| {
        let b = json!({"Container": web});
        let r = d.req("POST", &format!("/networks/wlback/{what}"), Some(&b));
        assert_eq!(r.0, 200);
        std::thread::sleep(std::time::Duration::from_millis(1100)); // bridge.rs may_reach
    };
    attach("connect");
    assert_eq!(ask(&web, &ip(&db), 80), "db-here\n");
    attach("disconnect");
    assert_eq!(ask(&web, &ip(&db), 80), "");
    for c in [web, db, app] {
        d.req("DELETE", &format!("/containers/{c}?force=1"), None);
    }
    for n in ["wlfront", "wlback"] {
        assert_eq!(d.req("DELETE", &format!("/networks/{n}"), None).0, 204);
    }
}

#[test]
#[ignore = "needs alpine:3.20"]
fn exec_plain_tty_detach_and_resize() {
    let d = Daemon::start();
    let id = run_sleeper(&d, json!({}));
    let mk = |b: Value| {
        let (st, v) = d.json("POST", &format!("/containers/{id}/exec"), Some(&b));
        assert_eq!(st, 201, "{v}");
        v["Id"].as_str().unwrap().to_string()
    };
    // non-tty: multiplexed stdout/stderr and the exit code
    let e = mk(
        json!({"Cmd": ["sh", "-c", "echo out; echo err >&2; exit 4"], "AttachStdout": true, "AttachStderr": true}),
    );
    let (_s, mut r) = hijack(
        &d,
        &format!("/exec/{e}/start"),
        &json!({"Detach": false, "Tty": false}),
    );
    let mut raw = Vec::new();
    r.read_to_end(&mut raw).unwrap();
    assert_eq!(demux(&raw), ("out\n".into(), "err\n".into()));
    let (_, j) = d.json("GET", &format!("/exec/{e}/json"), None);
    assert_eq!(
        (j["Running"].as_bool(), j["ExitCode"].as_i64()),
        (Some(false), Some(4)),
        "{j}"
    );
    // env, workdir, stdin through the hijacked connection
    let e = mk(
        json!({"Cmd": ["sh", "-c", "echo $FOO; pwd; cat"], "Env": ["FOO=bar"], "WorkingDir": "/etc", "AttachStdin": true, "AttachStdout": true}),
    );
    let (mut s, mut r) = hijack(&d, &format!("/exec/{e}/start"), &json!({}));
    s.write_all(b"piped\n").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut raw = Vec::new();
    r.read_to_end(&mut raw).unwrap();
    assert_eq!(demux(&raw).0, "bar\n/etc\npiped\n");
    // tty: raw stream, a pty, resize through /exec/{id}/resize
    let e = mk(
        json!({"Cmd": ["sh", "-c", "sleep 1; tty; stty size"], "Tty": true, "AttachStdout": true}),
    );
    let (_s, mut r) = hijack(&d, &format!("/exec/{e}/start"), &json!({"Tty": true}));
    assert_eq!(
        d.req("POST", &format!("/exec/{e}/resize?h=31&w=97"), None)
            .0,
        200
    );
    let mut raw = Vec::new();
    r.read_to_end(&mut raw).unwrap();
    let t = String::from_utf8(raw).unwrap();
    assert!(t.contains("/dev/pts/") && t.contains("31 97"), "{t:?}");
    // detach: 200 at once, exit code filled in later
    let e = mk(json!({"Cmd": ["sh", "-c", "sleep 1; exit 6"]}));
    assert_eq!(
        d.req(
            "POST",
            &format!("/exec/{e}/start"),
            Some(&json!({"Detach": true}))
        )
        .0,
        200
    );
    let (_, j) = d.json("GET", &format!("/exec/{e}/json"), None);
    assert_eq!(j["Running"].as_bool(), Some(true));
    for _ in 0..100 {
        let (_, j) = d.json("GET", &format!("/exec/{e}/json"), None);
        if j["Running"] == false {
            assert_eq!(j["ExitCode"].as_i64(), Some(6));
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // errors
    assert_eq!(d.json("GET", "/exec/nosuch/json", None).0, 404);
    assert_eq!(
        d.json(
            "POST",
            &format!("/containers/{id}/exec"),
            Some(&json!({"Cmd": []}))
        )
        .0,
        400
    );
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert!(c["ExecIDs"].as_array().unwrap().len() >= 4);
    d.req("POST", &format!("/containers/{id}/kill"), None);
    d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!(
        d.json(
            "POST",
            &format!("/containers/{id}/exec"),
            Some(&json!({"Cmd": ["true"]}))
        )
        .0,
        409
    );
}

#[test]
#[ignore = "needs alpine:3.20"]
fn tty_container_console_size_and_resize() {
    let d = Daemon::start();
    let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", "sleep 1; stty size; cat"], "Tty": true, "OpenStdin": true,
        "HostConfig": {"ConsoleSize": [30, 100]}}));
    let (mut s, mut r) = hijack(
        &d,
        &format!("/containers/{id}/attach?stream=1&stdin=1&stdout=1"),
        &json!({}),
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    let mut got = String::new();
    let mut buf = [0u8; 256];
    while !got.contains("30 100") {
        let n = r.read(&mut buf).unwrap();
        assert!(n > 0, "{got:?}");
        got += &String::from_utf8_lossy(&buf[..n]);
    }
    assert!(
        !got.contains('\u{1}'),
        "tty stream is raw, not framed: {got:?}"
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/resize?h=20&w=50"), None)
            .0,
        200
    );
    s.write_all(b"ping\n").unwrap(); // echoed by the pty, then by cat
    while !got.contains("ping\r\nping") {
        let n = r.read(&mut buf).unwrap();
        assert!(n > 0, "{got:?}");
        got += &String::from_utf8_lossy(&buf[..n]);
    }
    // resize of a stopped container is refused
    d.req("POST", &format!("/containers/{id}/kill"), None);
    d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/resize?h=1&w=1"), None)
            .0,
        409
    );
}

#[test]
#[ignore = "needs alpine:3.20"]
fn images_tag_history_delete() {
    let d = Daemon::start();
    let (_, i) = d.json("GET", "/images/alpine:3.20/json", None);
    let id = i["Id"].as_str().unwrap().to_string();
    assert!(i["Size"].as_u64().unwrap() > 1_000_000, "{i}");
    // lookup by full id, by short id with and without sha256:
    for key in [id.clone(), id[7..19].to_string(), id[..19].to_string()] {
        let (st, j) = d.json("GET", &format!("/images/{key}/json"), None);
        assert_eq!((st, j["Id"].as_str()), (200, Some(id.as_str())), "{key}");
    }
    assert_eq!(d.json("GET", "/images/sha256:0000000000/json", None).0, 404);
    // tag, list (one entry, both tags), history
    assert_eq!(
        d.req(
            "POST",
            "/images/alpine:3.20/tag?repo=wltest/del&tag=1",
            None
        )
        .0,
        201
    );
    assert_eq!(
        d.req("POST", "/images/nosuch:1/tag?repo=x&tag=1", None).0,
        404
    );
    let (_, l) = d.json("GET", "/images/json", None);
    let e = l
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["Id"] == id.as_str())
        .unwrap();
    let t: Vec<&str> = e["RepoTags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    assert!(
        t.contains(&"alpine:3.20") && t.contains(&"wltest/del:1"),
        "{t:?}"
    );
    let (_, l) = d.json(
        "GET",
        "/images/json?filters=%7B%22reference%22%3A%5B%22wltest%2F*%22%5D%7D",
        None,
    );
    assert_eq!(l.as_array().unwrap().len(), 1);
    let (st, h) = d.json("GET", "/images/wltest/del:1/history", None);
    assert_eq!(st, 200);
    assert_eq!(h[0]["Id"].as_str(), Some(id.as_str()));
    assert!(
        h.as_array()
            .unwrap()
            .iter()
            .any(|x| x["Size"].as_u64().unwrap_or(0) > 1_000_000)
    );
    // untag only the alias; the image stays
    let (st, r) = d.json("DELETE", "/images/wltest/del:1", None);
    assert_eq!(
        (st, r[0]["Untagged"].as_str()),
        (200, Some("wltest/del:1")),
        "{r}"
    );
    assert_eq!(r.as_array().unwrap().len(), 1);
    assert_eq!(d.json("GET", "/images/alpine:3.20/json", None).0, 200);
    assert_eq!(d.json("DELETE", "/images/wltest/del:1", None).0, 404);
    // a container pins the tag it was created from (never delete alpine:3.20 itself here:
    // the store is shared with other work)
    assert_eq!(
        d.req(
            "POST",
            "/images/alpine:3.20/tag?repo=wltest/del&tag=2",
            None
        )
        .0,
        201
    );
    let c = d.create(json!({"Image": "wltest/del:2", "Cmd": ["true"]}));
    let (st, m) = d.json("DELETE", "/images/wltest/del:2", None);
    assert_eq!(st, 409, "{m}");
    assert!(m["message"].as_str().unwrap().contains("being used by"));
    assert_eq!(d.req("DELETE", &format!("/containers/{c}"), None).0, 204);
    assert_eq!(d.req("DELETE", "/images/wltest/del:2", None).0, 200);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn events_and_filters() {
    let d = Daemon::start();
    let t0 = unix_now() - 1;
    let id = d.create(json!({"Image": IMG, "Cmd": ["true"], "Labels": {"wl.test": "yes"}}));
    d.req("POST", &format!("/containers/{id}/start"), None);
    d.json("POST", &format!("/containers/{id}/wait"), None);
    let other = d.create(json!({"Image": IMG, "Cmd": ["true"]}));
    // history replay with since/until
    let q = format!("/events?since={t0}&until={}", unix_now() + 1);
    let (st, _, b) = d.req("GET", &q, None);
    assert_eq!(st, 200);
    let evs: Vec<Value> = String::from_utf8(b)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let acts: Vec<(&str, &str)> = evs
        .iter()
        .filter(|e| e["id"] == id.as_str())
        .map(|e| (e["Type"].as_str().unwrap(), e["Action"].as_str().unwrap()))
        .collect();
    assert_eq!(
        acts,
        [
            ("container", "create"),
            ("container", "start"),
            ("container", "die")
        ],
        "{evs:?}"
    );
    let e = evs.iter().find(|e| e["Action"] == "die").unwrap();
    assert_eq!(
        (
            e["Actor"]["Attributes"]["exitCode"].as_str(),
            e["Actor"]["Attributes"]["wl.test"].as_str(),
            e["from"].as_str()
        ),
        (Some("0"), Some("yes"), Some(IMG))
    );
    // filters
    let f = |filters: &str| {
        let q = format!(
            "/events?since={t0}&until={}&filters={filters}",
            unix_now() + 1
        );
        let (_, _, b) = d.req("GET", &q, None);
        String::from_utf8(b).unwrap().lines().count()
    };
    assert_eq!(f("%7B%22event%22%3A%5B%22die%22%5D%7D"), 1);
    assert_eq!(f("%7B%22label%22%3A%5B%22wl.test%3Dyes%22%5D%7D"), 3);
    assert_eq!(f("%7B%22type%22%3A%5B%22volume%22%5D%7D"), 0);
    // live stream: an event produced while connected arrives
    let mut s = d.conn();
    write!(
        s,
        "GET /events?filters=%7B%22event%22%3A%5B%22destroy%22%5D%7D HTTP/1.1\r\nHost: x\r\n\r\n"
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    d.req("DELETE", &format!("/containers/{other}"), None);
    let mut r = BufReader::new(s);
    let mut l = String::new();
    loop {
        l.clear();
        r.read_line(&mut l).unwrap();
        if l.starts_with('{') {
            break;
        }
    }
    let e: Value = serde_json::from_str(&l).unwrap();
    assert_eq!(
        (e["Action"].as_str(), e["id"].as_str()),
        (Some("destroy"), Some(other.as_str()))
    );
    // container list filters
    let list = |q: &str| {
        d.json("GET", &format!("/containers/json?all=1&filters={q}"), None)
            .1
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(list("%7B%22label%22%3A%5B%22wl.test%22%5D%7D"), 1);
    assert_eq!(list("%7B%22label%22%3A%5B%22wl.test%3Dno%22%5D%7D"), 0);
    assert_eq!(
        list(&format!("%7B%22id%22%3A%5B%22{}%22%5D%7D", &id[..8])),
        1
    );
    assert_eq!(list("%7B%22status%22%3A%5B%22exited%22%5D%7D"), 1);
    assert_eq!(list("%7B%22status%22%3A%5B%22running%22%5D%7D"), 0);
    assert_eq!(list("%7B%22ancestor%22%3A%5B%22alpine%3A3.20%22%5D%7D"), 1);
    assert_eq!(list("%7B%22exited%22%3A%5B%220%22%5D%7D"), 1);
    let (_, l) = d.json("GET", "/containers/json?all=1", None);
    assert_eq!(l[0]["Labels"]["wl.test"], "yes");
    assert!(l[0]["Status"].as_str().unwrap().starts_with("Exited (0)"));
}

#[test]
#[ignore = "needs alpine:3.20"]
fn networks_and_volumes() {
    let d = Daemon::start();
    // default networks
    let (st, l) = d.json("GET", "/networks", None);
    let names: Vec<&str> = l
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["Name"].as_str().unwrap())
        .collect();
    assert_eq!(
        (
            st,
            ["bridge", "host", "none"].iter().all(|n| names.contains(n))
        ),
        (200, true)
    );
    let (_, b) = d.json("GET", "/networks/bridge", None);
    assert_eq!(b["IPAM"]["Config"][0]["Subnet"], "172.17.0.0/16");
    assert_eq!(d.req("DELETE", "/networks/bridge", None).0, 403);
    assert_eq!(d.json("GET", "/networks/nosuch", None).0, 404);
    // user network: the first free subnet (another daemon may have 172.18), labels, duplicate name
    let (st, n) = d.json(
        "POST",
        "/networks/create",
        Some(&json!({"Name": "wlnet1", "Labels": {"a": "b"}})),
    );
    assert_eq!(st, 201, "{n}");
    let nid = n["Id"].as_str().unwrap().to_string();
    assert_eq!(
        d.json("POST", "/networks/create", Some(&json!({"Name": "wlnet1"})))
            .0,
        409
    );
    let (_, i) = d.json("GET", &format!("/networks/{}", &nid[..12]), None);
    assert_eq!(i["Labels"]["a"], "b");
    let subnet = i["IPAM"]["Config"][0]["Subnet"].as_str().unwrap();
    let pool = subnet.strip_suffix(".0.0/16").unwrap();
    let nth: u8 = pool.strip_prefix("172.").unwrap().parse().unwrap();
    assert!((18..=31).contains(&nth) && nth != 30, "{subnet}");
    let (_, l) = d.json(
        "GET",
        "/networks?filters=%7B%22label%22%3A%5B%22a%3Db%22%5D%7D",
        None,
    );
    assert_eq!(l.as_array().unwrap().len(), 1);
    // a container created on it gets an address and aliases; connect/disconnect
    let c = d.create(
        json!({"Image": IMG, "Cmd": ["true"], "HostConfig": {"NetworkMode": "wlnet1"},
        "NetworkingConfig": {"EndpointsConfig": {"wlnet1": {"Aliases": ["web"]}}}}),
    );
    let (_, ci) = d.json("GET", &format!("/containers/{c}/json"), None);
    let ep = &ci["NetworkSettings"]["Networks"]["wlnet1"];
    assert_eq!(ep["IPAddress"], format!("{pool}.0.2"));
    assert!(ep["Aliases"].as_array().unwrap().iter().any(|a| a == "web"));
    let (_, i) = d.json("GET", "/networks/wlnet1", None);
    let cidr = format!("{pool}.0.2/16");
    assert_eq!(i["Containers"][c.as_str()]["IPv4Address"], cidr);
    assert_eq!(d.req("DELETE", "/networks/wlnet1", None).0, 403, "in use");
    assert_eq!(
        d.req(
            "POST",
            "/networks/bridge/connect",
            Some(&json!({"Container": c}))
        )
        .0,
        200
    );
    let (_, ci) = d.json("GET", &format!("/containers/{c}/json"), None);
    assert_eq!(
        ci["NetworkSettings"]["Networks"]["bridge"]["IPAddress"],
        format!("{pool}.0.2"), // one address per container
    );
    assert_eq!(
        d.req(
            "POST",
            "/networks/bridge/disconnect",
            Some(&json!({"Container": c}))
        )
        .0,
        200
    );
    assert_eq!(
        d.req(
            "POST",
            "/networks/bridge/disconnect",
            Some(&json!({"Container": c}))
        )
        .0,
        403
    );
    let (_, l) = d.json(
        "GET",
        "/containers/json?all=1&filters=%7B%22network%22%3A%5B%22wlnet1%22%5D%7D",
        None,
    );
    assert_eq!(l.as_array().unwrap().len(), 1);
    d.req("DELETE", &format!("/containers/{c}"), None);
    assert_eq!(d.req("DELETE", "/networks/wlnet1", None).0, 204);
    assert_eq!(d.json("POST", "/networks/prune", None).0, 200);
    // volumes
    assert_eq!(
        d.json(
            "POST",
            "/volumes/create",
            Some(&json!({"Name": "bad/name"}))
        )
        .0,
        400
    );
    let (st, v) = d.json(
        "POST",
        "/volumes/create",
        Some(&json!({"Name": "wlvol1", "Labels": {"k": "v"}})),
    );
    assert_eq!(st, 201, "{v}");
    assert!(v["Mountpoint"].as_str().unwrap().ends_with("_data"));
    assert_eq!(d.json("GET", "/volumes/wlvol1", None).1["Labels"]["k"], "v");
    let (_, l) = d.json(
        "GET",
        "/volumes?filters=%7B%22label%22%3A%5B%22k%3Dv%22%5D%7D",
        None,
    );
    assert_eq!(l["Volumes"].as_array().unwrap().len(), 1);
    // data persists across containers; Binds and Mounts forms
    let run = |binds: Value, mounts: Value, cmd: &str| {
        let c = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", cmd], "HostConfig": {"Binds": binds, "Mounts": mounts}}));
        d.req("POST", &format!("/containers/{c}/start"), None);
        d.json("POST", &format!("/containers/{c}/wait"), None);
        let (_, _, b) = d.req("GET", &format!("/containers/{c}/logs?stdout=1"), None);
        (c, demux(&b).0)
    };
    let (c1, _) = run(json!(["wlvol1:/data"]), json!([]), "echo kept > /data/f");
    let (_, ci) = d.json("GET", &format!("/containers/{c1}/json"), None);
    assert_eq!(
        (
            ci["Mounts"][0]["Type"].as_str(),
            ci["Mounts"][0]["Name"].as_str(),
            ci["Mounts"][0]["Destination"].as_str()
        ),
        (Some("volume"), Some("wlvol1"), Some("/data"))
    );
    let (c2, out) = run(
        json!([]),
        json!([{"Type": "volume", "Source": "wlvol1", "Target": "/v2", "ReadOnly": true}]),
        "cat /v2/f; echo x > /v2/g 2>/dev/null || echo ro",
    );
    assert_eq!(out, "kept\nro\n");
    assert_eq!(d.req("DELETE", "/volumes/wlvol1", None).0, 409, "in use");
    d.req("DELETE", &format!("/containers/{c1}"), None);
    d.req("DELETE", &format!("/containers/{c2}"), None);
    // implicit creation by name, prune keeps named volumes
    let (c3, _) = run(json!(["wlvol2:/d"]), json!([]), "true");
    d.req("DELETE", &format!("/containers/{c3}"), None);
    assert_eq!(
        d.json("POST", "/volumes/prune", None).1["VolumesDeleted"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(d.req("DELETE", "/volumes/wlvol2", None).0, 204);
    assert_eq!(d.req("DELETE", "/volumes/wlvol1", None).0, 204);
    assert_eq!(d.req("DELETE", "/volumes/wlvol1", None).0, 404);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn top_stats_pause_rename_update_archive() {
    let d = Daemon::start();
    let id = run_sleeper(
        &d,
        json!({"HostConfig": {"Memory": 67108864, "NanoCpus": 500000000, "PidsLimit": 50}}),
    );
    // top
    let mut t = Value::Null;
    for _ in 0..50 {
        t = d.json("GET", &format!("/containers/{id}/top"), None).1;
        if !t["Processes"].as_array().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(t["Titles"][1], "PID");
    assert!(
        t["Processes"][0][7].as_str().unwrap().contains("sleep"),
        "{t}"
    );
    // stats (one-shot) incl. the configured memory limit, and a short stream
    let (_, s) = d.json("GET", &format!("/containers/{id}/stats?stream=0"), None);
    assert_eq!(s["memory_stats"]["limit"].as_u64(), Some(67108864));
    assert!(
        s["memory_stats"]["usage"].as_u64().unwrap() > 0
            && s["pids_stats"]["current"].as_u64().unwrap() >= 1,
        "{s}"
    );
    assert!(
        s["cpu_stats"]["system_cpu_usage"].as_u64().unwrap() > 0
            && s["precpu_stats"]["cpu_usage"]["total_usage"].is_u64()
    );
    let mut sc = d.conn();
    write!(sc, "GET /containers/{id}/stats HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut r = BufReader::new(sc);
    let mut n = 0;
    while n < 2 {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        if l.starts_with('{') {
            assert_eq!(
                serde_json::from_str::<Value>(&l).unwrap()["id"].as_str(),
                Some(id.as_str())
            );
            n += 1;
        }
    }
    drop(r);
    // rename
    assert_eq!(
        d.req(
            "POST",
            &format!("/containers/{id}/rename?name=renamed1"),
            None
        )
        .0,
        204
    );
    assert_eq!(d.json("GET", "/containers/renamed1/json", None).0, 200);
    assert_eq!(
        d.json("GET", &format!("/containers/{id}/json"), None).1["Name"],
        "/renamed1"
    );
    assert_eq!(
        d.req(
            "POST",
            &format!("/containers/{id}/rename?name=bad%2Fname"),
            None
        )
        .0,
        400
    );
    let o = d.create(json!({"Image": IMG, "Cmd": ["true"]}));
    assert_eq!(
        d.req(
            "POST",
            &format!("/containers/{o}/rename?name=renamed1"),
            None
        )
        .0,
        409
    );
    // pause / unpause
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/pause"), None).0,
        204
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/pause"), None).0,
        409
    );
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(
        (
            c["State"]["Status"].as_str(),
            c["State"]["Paused"].as_bool(),
            c["State"]["Running"].as_bool()
        ),
        (Some("paused"), Some(true), Some(true))
    );
    let (_, l) = d.json(
        "GET",
        "/containers/json?filters=%7B%22status%22%3A%5B%22paused%22%5D%7D",
        None,
    );
    assert_eq!(l.as_array().unwrap().len(), 1);
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/unpause"), None).0,
        204
    );
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/unpause"), None).0,
        409
    );
    // update (restart policy) and inspect HostConfig
    let (st, _) = d.json(
        "POST",
        &format!("/containers/{id}/update"),
        Some(&json!({"RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 3}})),
    );
    assert_eq!(st, 200);
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(
        (
            c["HostConfig"]["RestartPolicy"]["Name"].as_str(),
            c["HostConfig"]["Memory"].as_u64()
        ),
        (Some("on-failure"), Some(67108864))
    );
    // archive: stat (HEAD), GET a file as tar, PUT a tar back
    let (st, head, _) = d.req(
        "HEAD",
        &format!("/containers/{id}/archive?path=/etc/hostname"),
        None,
    );
    assert!(
        st == 200 && head.contains("X-Docker-Container-Path-Stat: "),
        "{head}"
    );
    let (st, _, tar) = d.req(
        "GET",
        &format!("/containers/{id}/archive?path=/etc/hostname"),
        None,
    );
    assert!(
        st == 200 && tar.len() >= 512 && String::from_utf8_lossy(&tar[..8]).starts_with("hostname")
    );
    assert_eq!(
        d.req(
            "GET",
            &format!("/containers/{id}/archive?path=/nosuch"),
            None
        )
        .0,
        404
    );
    let mut t = vec![0u8; 1024];
    t[..5].copy_from_slice(b"up.sh"); // one 5-byte file "hello" in a ustar block
    t[100..107].copy_from_slice(b"0000644");
    t[124..135].copy_from_slice(b"00000000005");
    t[156] = b'0';
    t[257..262].copy_from_slice(b"ustar");
    t[148..156].copy_from_slice(b"        ");
    let sum: u32 = t[..512].iter().map(|b| u32::from(*b)).sum();
    t[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    t[512..517].copy_from_slice(b"hello");
    t.extend(vec![0u8; 1024]);
    let mut s = d.conn();
    write!(s, "PUT /containers/{id}/archive?path=/tmp HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", t.len()).unwrap();
    s.write_all(&t).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    assert_eq!(split(&raw).0, 200, "{}", String::from_utf8_lossy(&raw));
    let (_, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/archive?path=/tmp/up.sh"),
        None,
    );
    assert!(b.windows(5).any(|w| w == b"hello"));
    // a stopped container is served from its own layer
    d.req("POST", &format!("/containers/{id}/kill"), None);
    d.json("POST", &format!("/containers/{id}/wait"), None);
    let (st, _, b) = d.req(
        "GET",
        &format!("/containers/{id}/archive?path=/tmp/up.sh"),
        None,
    );
    let hello = b.windows(5).any(|w| w == b"hello");
    assert!(st == 200 && hello, "{st} {}", String::from_utf8_lossy(&b));
}

#[test]
#[ignore = "needs alpine:3.20"]
fn restart_policy_health_stop_signal() {
    let d = Daemon::start();
    // on-failure:2 restarts twice, then stays exited
    let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", "exit 3"], "HostConfig": {"RestartPolicy": {"Name": "on-failure", "MaximumRetryCount": 2}}}));
    d.req("POST", &format!("/containers/{id}/start"), None);
    for _ in 0..100 {
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        if c["RestartCount"] == 2 && c["State"]["Status"] == "exited" {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(1));
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(
        (
            c["RestartCount"].as_u64(),
            c["State"]["Status"].as_str(),
            c["State"]["ExitCode"].as_i64()
        ),
        (Some(2), Some("exited"), Some(3)),
        "{c}"
    );
    // always: restarts after a crash, but `stop` ends it for good
    let id = run_sleeper(
        &d,
        json!({"Cmd": ["sh", "-c", "trap 'exit 0' TERM; echo up; while :; do sleep 0.1; done"], "HostConfig": {"RestartPolicy": {"Name": "always"}}}),
    );
    is_up(&d, &id);
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/stop?t=20"), None)
            .0,
        204
    );
    std::thread::sleep(Duration::from_secs(1));
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(
        (c["State"]["Status"].as_str(), c["RestartCount"].as_u64()),
        (Some("exited"), Some(0)),
        "{c}"
    );
    // StopSignal from the config: SIGUSR1 handler exits 9
    let id = run_sleeper(
        &d,
        json!({"Cmd": ["sh", "-c", "trap 'exit 9' USR1; echo up; while :; do sleep 0.1; done"], "StopSignal": "SIGUSR1"}),
    );
    is_up(&d, &id);
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/stop?t=20"), None)
            .0,
        204
    );
    assert_eq!(
        d.json("GET", &format!("/containers/{id}/json"), None).1["State"]["ExitCode"].as_i64(),
        Some(9)
    );
    // healthcheck: starting -> unhealthy while /ready is missing -> healthy after it appears
    let hc = json!({"Test": ["CMD-SHELL", "test -f /ready"], "Interval": 1_000_000_000u64, "Timeout": 5_000_000_000u64, "Retries": 2});
    let id = run_sleeper(
        &d,
        json!({"Cmd": ["sh", "-c", "sleep 5; touch /ready; sleep 100"], "Healthcheck": hc}),
    );
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(c["State"]["Health"]["Status"], "starting");
    let health = |want: &str| {
        for _ in 0..100 {
            let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
            if c["State"]["Health"]["Status"] == want {
                return c;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("never {want}");
    };
    let c = health("unhealthy");
    assert!(c["State"]["Health"]["Log"][0]["ExitCode"].as_i64().unwrap() != 0);
    health("healthy");
    let (_, l) = d.json("GET", "/containers/json", None);
    assert!(
        l[0]["Status"].as_str().unwrap().ends_with("(healthy)"),
        "{l}"
    );
    let (_, l) = d.json(
        "GET",
        "/containers/json?filters=%7B%22health%22%3A%5B%22healthy%22%5D%7D",
        None,
    );
    assert_eq!(l.as_array().unwrap().len(), 1);
}

/// TCP is opt-in: containers can reach the host's loopback.
#[test]
fn serves_only_its_pipe_by_default() {
    let name = format!("wl-test-{}", std::process::id());
    let dir = std::env::temp_dir().join(&name);
    let mut child = Command::new(env!("CARGO_BIN_EXE_winlinux-dockerd"))
        .args(["--pipe", &name, "--state-dir"])
        .arg(&dir)
        // no container is started; `cargo test` alone does not build winlinux.exe
        .env("WINLINUX_EXE", env!("CARGO_BIN_EXE_winlinux-dockerd"))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let path = format!(r"\\.\pipe\{name}");
    let mut open = std::fs::File::options();
    let open = open.read(true).write(true);
    let mut p = (0..100)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(20));
            open.open(&path).ok()
        })
        .expect("pipe");
    p.write_all(b"GET /_ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut b = [0; 15];
    let r = p.read_exact(&mut b);
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    r.unwrap();
    assert_eq!(&b, b"HTTP/1.1 200 OK");
    assert_eq!(line.trim(), format!("listening npipe:////./pipe/{name}"));
}

#[test]
#[ignore = "needs alpine:3.20"]
fn pause_freezes_the_container() {
    let d = Daemon::start();
    // pid 1 counts and writes to its layer all the time: SIGSTOP would not stop it
    let script = "trap 'echo usr' USR1; trap 'echo got; exit 7' TERM
                  while :; do echo x >> /f; wc -l < /f; sleep 0.02; done";
    let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", script]}));
    let post = |p: &str| d.req("POST", &format!("/containers/{id}/{p}"), None).0;
    let out = || {
        let (_, _, b) = d.req("GET", &format!("/containers/{id}/logs?stdout=1"), None);
        demux(&b).0
    };
    let paused = || {
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        c["State"]["Paused"].as_bool().unwrap()
    };
    let grows = || {
        let before = out().len();
        let t = Instant::now();
        while out().len() <= before {
            assert!(t.elapsed() < Duration::from_secs(20), "no more output");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    assert_eq!(post("start"), 204);
    grows();
    // frozen: nothing runs; a layer is never left locked (`changes` reads it)
    for _ in 0..10 {
        assert_eq!(post("pause"), 204);
        std::thread::sleep(Duration::from_millis(200)); // output on its way
        let before = out();
        let (st, c) = d.json("GET", &format!("/containers/{id}/changes"), None);
        assert_eq!(st, 200, "{c}");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(before, out());
        assert_eq!(post("unpause"), 204);
        grows();
    }
    assert_eq!(post("pause"), 204);
    let (st, m) = d.json(
        "POST",
        &format!("/containers/{id}/exec"),
        Some(&json!({"Cmd": ["true"]})),
    );
    assert_eq!(st, 409);
    assert!(m["message"].as_str().unwrap().contains("is paused"), "{m}");
    assert_eq!(d.req("DELETE", &format!("/containers/{id}"), None).0, 409);
    // without a StopSignal of its own, any signal thaws (moby's killWithSignal)
    assert_eq!(post("kill?signal=USR1"), 204);
    assert!(!paused());
    grows();
    assert!(out().contains("usr"));
    // stop: thawed, so that the trap runs
    assert_eq!(post("pause"), 204);
    assert_eq!(post("stop?t=30"), 204);
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    assert_eq!(c["State"]["ExitCode"].as_i64(), Some(7), "{c}");
    assert!(out().contains("got"));
    // kill and forced removal of a frozen container
    assert_eq!(post("start"), 204);
    grows();
    assert_eq!(post("pause"), 204);
    assert_eq!(post("kill"), 204);
    let (_, w) = d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!(w["StatusCode"].as_i64(), Some(137));
    assert_eq!(post("start"), 204);
    grows();
    assert_eq!(post("pause"), 204);
    let rm = d.req("DELETE", &format!("/containers/{id}?force=1"), None);
    assert_eq!(rm.0, 204);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn oom_killed_is_reported() {
    let d = Daemon::start();
    // dd needs 500 MB for its buffer; the shell lives on and reads the counters
    let script = "dd if=/dev/zero of=/dev/null bs=500M count=1; echo $?;
                  grep -E '^oom' /sys/fs/cgroup/memory.events";
    let since = unix_now();
    let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", script],
        "HostConfig": {"Memory": 134217728}}));
    let run = |id: &str| {
        assert_eq!(
            d.req("POST", &format!("/containers/{id}/start"), None).0,
            204
        );
        d.json("POST", &format!("/containers/{id}/wait"), None);
        d.json("GET", &format!("/containers/{id}/json"), None).1
    };
    let c = run(&id);
    assert_eq!(c["State"]["OOMKilled"].as_bool(), Some(true), "{c}");
    assert_eq!(c["State"]["ExitCode"].as_i64(), Some(0), "{c}");
    let (_, _, logs) = d.req("GET", &format!("/containers/{id}/logs?stdout=1"), None);
    assert_eq!(demux(&logs).0, "137\noom 1\noom_kill 1\noom_group_kill 0\n");
    let until = unix_now() + 1;
    let filter = "filters=%7B%22event%22%3A%5B%22oom%22%5D%7D";
    let (_, _, events) = d.req(
        "GET",
        &format!("/events?since={since}&until={until}&{filter}"),
        None,
    );
    assert!(String::from_utf8_lossy(&events).contains(&id));
    let c = run(&d.create(json!({"Image": IMG, "Cmd": ["true"]})));
    assert_eq!(c["State"]["OOMKilled"].as_bool(), Some(false), "{c}");
}

#[test]
#[ignore = "needs alpine:3.20"]
fn seccomp_profiles() {
    let d = Daemon::start();
    let create = |opt: &str| {
        json!({"Image": IMG, "Cmd": ["sh", "-c", "mkdir /x && echo made"],
            "HostConfig": {"SecurityOpt": [opt]}})
    };
    // what the docker CLI sends for `--security-opt seccomp=FILE`
    let profile = r#"seccomp={"defaultAction":"SCMP_ACT_ALLOW","syscalls":
        [{"names":["mkdir","mkdirat"],"action":"SCMP_ACT_ERRNO","errnoRet":13}]}"#;
    let id = d.create(create(profile));
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    let (_, w) = d.json("POST", &format!("/containers/{id}/wait"), None);
    assert_eq!(w["StatusCode"].as_i64(), Some(1));
    let (_, _, logs) = d.req("GET", &format!("/containers/{id}/logs?stderr=1"), None);
    assert!(demux(&logs).1.contains("Permission denied"));
    let id = d.create(create(
        r#"seccomp={"defaultAction":"SCMP_ACT_ALLOW","sys":[]}"#,
    ));
    let (st, m) = d.json("POST", &format!("/containers/{id}/start"), None);
    assert_eq!(st, 500);
    let m = m["message"].as_str().unwrap();
    assert!(
        m.starts_with("Decoding seccomp profile failed: unknown key"),
        "{m}"
    );
    let (st, _) = d.json("POST", "/containers/create", Some(&create("what=ever")));
    assert_eq!(st, 400);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn exec_privileged_and_no_new_privileges() {
    let d = Daemon::start();
    let id = d.create(json!({"Image": IMG, "Cmd": ["sleep", "60"],
        "HostConfig": {"SecurityOpt": ["no-new-privileges"]}}));
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    let status = |extra: Value| {
        let mut b = json!({"AttachStdout": true,
            "Cmd": ["grep", "-E", "^(CapEff|CapBnd|NoNewPrivs|Seccomp):", "/proc/self/status"]});
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (_, x) = d.json("POST", &format!("/containers/{id}/exec"), Some(&b));
        let x = x["Id"].as_str().unwrap().to_string();
        let (_, _, out) = d.req("POST", &format!("/exec/{x}/start"), Some(&json!({})));
        demux(&out).0.replace('\t', " ")
    };
    let docker = "00000000a80425fb";
    let all = "000001ffffffffff";
    let want =
        |eff: &str, bnd: &str| format!("CapEff: {eff}\nCapBnd: {bnd}\nNoNewPrivs: 1\nSeccomp: 2\n");
    assert_eq!(status(json!({})), want(docker, docker));
    assert_eq!(
        status(json!({"User": "1000"})),
        want("0000000000000000", docker)
    );
    assert_eq!(status(json!({"Privileged": true})), want(all, all));
    d.req("DELETE", &format!("/containers/{id}?force=1"), None);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn shm_size() {
    let d = Daemon::start();
    let script = "df -k /dev/shm | awk 'END{print $2}'; grep -c ' /dev/shm ' /proc/mounts
                  dd if=/dev/zero of=/dev/shm/x bs=64k count=20; stat -c %s /dev/shm/x";
    let run = |hc: Value| {
        let id = d.create(json!({"Image": IMG, "Cmd": ["sh", "-c", script], "HostConfig": hc}));
        d.req("POST", &format!("/containers/{id}/start"), None);
        d.req("POST", &format!("/containers/{id}/wait"), None);
        let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
        let (_, _, b) = d.req(
            "GET",
            &format!("/containers/{id}/logs?stdout=1&stderr=1"),
            None,
        );
        (demux(&b), c["HostConfig"]["ShmSize"].as_u64().unwrap())
    };
    let ((out, e), shm) = run(json!({"ShmSize": 1 << 20}));
    assert_eq!((out.as_str(), shm), ("1024\n1\n1048576\n", 1 << 20), "{e}");
    assert!(e.contains("No space left"), "{e}");
    // what the docker CLI sends without --shm-size
    let ((out, e), shm) = run(json!({"ShmSize": 0}));
    assert!(out.ends_with("\n1\n1310720\n"), "{out} {e}");
    assert_eq!(shm, 64 << 20);
    let body = json!({"Image": IMG, "HostConfig": {"ShmSize": -1}});
    assert_eq!(d.json("POST", "/containers/create", Some(&body)).0, 400);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn cp_needs_no_tar_in_the_image() {
    let d = Daemon::start();
    let bind = std::env::temp_dir().join(format!("wl-cp-{}", std::process::id()));
    std::fs::create_dir_all(&bind).unwrap();
    std::fs::write(bind.join("host.txt"), "from the host").unwrap();
    // busybox is gone before anything is copied: no tar, no stat, no shell
    let script = "echo data > /v/in-volume; echo big > /tmp/f; ln -s f /tmp/link; mknod /tmp/pipe p
                  cp /bin/busybox /bin/sleep.copy; ln -sf sleep.copy /bin/sleep
                  rm /bin/busybox; exec /bin/sleep 60";
    let id = d.create(json!({"Image": IMG, "Volumes": {"/v": {}}, "Cmd": ["sh", "-c", script],
        "HostConfig": {"Binds": [format!("{}:/b", bind.display()), format!("{}:/ro:ro", bind.display())]}}));
    assert_eq!(
        d.req("POST", &format!("/containers/{id}/start"), None).0,
        204
    );
    let get = |path: &str| {
        let (st, head, b) = d.req(
            "GET",
            &format!("/containers/{id}/archive?path={path}"),
            None,
        );
        let mut files = Vec::new();
        if st == 200 {
            assert!(head.contains("X-Docker-Container-Path-Stat: "), "{head}");
            for e in tar::Archive::new(b.as_slice()).entries().unwrap() {
                let mut e = e.unwrap();
                let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
                let mut s = Vec::new();
                e.read_to_end(&mut s).unwrap();
                files.push((name, String::from_utf8_lossy(&s).into_owned()));
            }
        }
        (st, files)
    };
    let put =
        |path: &str, t: &[u8]| d.send("PUT", &format!("/containers/{id}/archive?path={path}"), t);
    let t = Instant::now();
    while get("/bin/busybox").0 != 404 {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "busybox is still there"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let one = |name: &str, s: &str| (200, vec![(name.to_string(), s.to_string())]);
    for state in ["running", "paused", "stopped"] {
        match state {
            "paused" => assert_eq!(
                d.req("POST", &format!("/containers/{id}/pause"), None).0,
                204
            ),
            "stopped" => {
                assert_eq!(
                    d.req("POST", &format!("/containers/{id}/unpause"), None).0,
                    204
                );
                d.req("POST", &format!("/containers/{id}/kill"), None);
                d.json("POST", &format!("/containers/{id}/wait"), None);
            }
            _ => {}
        }
        assert_eq!(get("/tmp/f"), one("f", "big\n"), "{state}");
        assert_eq!(get("/v/in-volume"), one("in-volume", "data\n"), "{state}");
        let (st, files) = get("/tmp");
        let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(st, 200);
        for n in ["tmp/", "tmp/f", "tmp/link", "tmp/pipe"] {
            assert!(names.contains(&n), "{names:?}");
        }
        let (st, _, m) = put("/tmp", &tar_of(&[(state, b"sent")]));
        assert_eq!(st, 200, "{state}: {}", String::from_utf8_lossy(&m));
        assert_eq!(get(&format!("/tmp/{state}")), one(state, "sent"));
        assert_eq!(put("/v", &tar_of(&[(state, b"sent")])).0, 200, "{state}");
        assert_eq!(get("/tmp/nosuch").0, 404);
        assert_eq!(put("/tmp/nosuch", &tar_of(&[("x", b"")])).0, 404);
        // a paused container's bind mounts are out of reach, and must not look empty
        if state == "paused" {
            assert_eq!(get("/b/host.txt").0, 500);
        } else {
            assert_eq!(
                get("/b/host.txt"),
                one("host.txt", "from the host"),
                "{state}"
            );
            assert_eq!(put("/b", &tar_of(&[(state, b"out")])).0, 200, "{state}");
            assert_eq!(std::fs::read(bind.join(state)).unwrap(), b"out");
            assert_eq!(put("/ro", &tar_of(&[("x", b"")])).0, 403, "{state}");
        }
    }
    let (st, _, m) = put("/", &tar_of(&[("tmp", b"")]));
    let m = String::from_utf8_lossy(&m);
    assert!(
        st == 500 && m.contains("cannot overwrite directory"),
        "{st} {m}"
    );
    // v: the anonymous volume is in the store every test daemon shares
    d.req("DELETE", &format!("/containers/{id}?force=1&v=1"), None);
    let _ = std::fs::remove_dir_all(&bind);
}

#[test]
#[ignore = "needs alpine:3.20"]
fn log_rotation() {
    let d = Daemon::start();
    let opts = |o: Value| {
        json!({"Image": IMG, "Cmd": ["sh", "-c", "i=0; while [ $i -lt 400 ]; do echo line $i; i=$((i+1)); done"],
            "HostConfig": {"LogConfig": {"Type": "json-file", "Config": o}}})
    };
    let id = d.create(opts(json!({"max-size": "2k", "max-file": "3"})));
    d.req("POST", &format!("/containers/{id}/start"), None);
    d.req("POST", &format!("/containers/{id}/wait"), None);
    let logs = |q: &str| {
        let (_, _, b) = d.req("GET", &format!("/containers/{id}/logs?stdout=1{q}"), None);
        demux(&b).0
    };
    let all = logs("");
    let lines: Vec<&str> = all.lines().collect();
    assert!(lines.len() > 20 && lines.len() < 200, "{}", lines.len());
    assert_eq!(*lines.last().unwrap(), "line 399");
    let first: usize = lines[0][5..].parse().unwrap();
    assert_eq!(first + lines.len(), 400, "a gap");
    assert_eq!(logs("&tail=3"), "line 397\nline 398\nline 399\n");
    let (_, c) = d.json("GET", &format!("/containers/{id}/json"), None);
    let log = c["LogPath"].as_str().unwrap().to_string();
    for (n, there) in [(1, true), (2, true), (3, false)] {
        assert_eq!(
            std::path::Path::new(&format!("{log}.{n}")).exists(),
            there,
            "{n}"
        );
    }
    assert_eq!(c["HostConfig"]["LogConfig"]["Config"]["max-file"], "3");
    let bad = opts(json!({"max-file": "0"}));
    let (st, m) = d.json("POST", "/containers/create", Some(&bad));
    assert_eq!(
        (st, m["message"].as_str().unwrap()),
        (400, "max-file cannot be less than 1")
    );
}
