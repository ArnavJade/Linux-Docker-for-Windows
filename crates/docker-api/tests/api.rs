//! End-to-end tests: start winlinux-dockerd on an ephemeral port and speak raw HTTP.
//! Need the pulled `alpine:3.20` image, so they are #[ignore]d for plain `cargo test`;
//! the Stage 5 gate runs them with `-- --ignored`.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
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
        let dir = std::env::temp_dir().join(format!(
            "wl-dockerd-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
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
        let mut s = self.conn();
        let b = body.map(|b| b.to_string()).unwrap_or_default();
        write!(s, "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{b}", b.len()).unwrap();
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
