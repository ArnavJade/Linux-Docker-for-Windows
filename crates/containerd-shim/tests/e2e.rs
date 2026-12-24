//! Plays containerd: a gRPC client for the snapshotter, a TTRPC client for the shim, the server
//! for its events and the pipes of a client. The test with containers needs the pulled image
//! `alpine:3.20` and winlinux.exe (WINLINUX_EXE), so it is #[ignore]d like those of dockerd.
use containerd_winlinux::pb::{Enc, Msg};
use containerd_winlinux::snapshots::{Snapshots, serve};
use containerd_winlinux::*;
use engine_vfs::Store;
use engine_vfs::store::{hex, sha256_bytes};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;

fn unique(what: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    format!("wl-ctrd-{what}-{}-{n}", std::process::id())
}

fn pipe_name(what: &str) -> String {
    format!(r"\\.\pipe\{}", unique(what))
}

fn temp() -> PathBuf {
    std::env::temp_dir().join(unique("test"))
}

/// Runs `f` on the test's runtime. That one never ends: a pipe closes only when a runtime has
/// seen its last write complete.
fn background<T: Send + 'static>(
    f: impl Future<Output = T> + Send + 'static,
) -> impl FnOnce() -> T {
    static RT: OnceLock<tokio::runtime::Handle> = OnceLock::new();
    let rt = RT.get_or_init(|| {
        let rt = shim::runtime().unwrap();
        let handle = rt.handle().clone();
        std::thread::spawn(move || rt.block_on(std::future::pending::<()>()));
        handle
    });
    let (tx, rx) = mpsc::channel();
    rt.spawn(async move { drop(tx.send(f.await)) });
    move || rx.recv().unwrap()
}

struct Snapshotter {
    pipe: String,
    dir: PathBuf,
}

impl Snapshotter {
    fn new() -> Snapshotter {
        let (pipe, dir) = (pipe_name("snap"), temp());
        std::fs::create_dir_all(dir.join("content/blobs/sha256")).unwrap();
        let s = Snapshots::open(Store::new(dir.join("root")).unwrap(), dir.join("content"));
        let (s, p) = (s.unwrap(), pipe.clone());
        let _ = background(async move { serve(s, &p).await });
        while !Path::new(&pipe).exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        Snapshotter { pipe, dir }
    }

    /// Puts a blob into the "content store"; its descriptor.
    fn blob(&self, data: &[u8]) -> Enc {
        let h = hex(&sha256_bytes(data));
        std::fs::write(self.dir.join("content/blobs/sha256").join(&h), data).unwrap();
        let d = Enc::new().str(1, "application/vnd.oci.image.layer.v1.tar+gzip");
        d.str(2, &format!("sha256:{h}")).num(3, data.len() as u64)
    }

    /// A gRPC call as grpc-go makes it.
    fn call(&self, path: &str, m: Enc) -> Res<Vec<u8>> {
        shim::runtime().unwrap().block_on(async {
            let c = loop {
                match ClientOptions::new().open(&self.pipe) {
                    Ok(c) => break c,
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            };
            let (h2, conn) = h2::client::handshake(c).await.unwrap();
            tokio::spawn(conn);
            let mut h2 = h2.ready().await.unwrap();
            let req = http::Request::post(format!("http://localhost{path}"));
            let req = req
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let (resp, mut body) = h2.send_request(req, false).unwrap();
            body.send_data(grpc::frame(&m.0).into(), true).unwrap();
            let mut resp = resp.await.unwrap().into_body();
            let mut data = Vec::new();
            while let Some(d) = resp.data().await {
                data.extend_from_slice(&d.unwrap());
            }
            let t = resp.trailers().await.unwrap().unwrap();
            match t["grpc-status"].to_str().unwrap() {
                "0" => Ok(grpc::unframe(&data).unwrap().to_vec()),
                n => fail(n.parse().unwrap(), t["grpc-message"].to_str().unwrap()),
            }
        })
    }

    fn snap(&self, method: &str, m: Enc) -> Res<Vec<u8>> {
        let path = format!("/containerd.services.snapshots.v1.Snapshots/{method}");
        self.call(&path, m)
    }

    /// Unpacks `tar_gz` as containerd does; the mounts of the extraction snapshot.
    fn unpack(&self, name: &str, parent: &str, tar_gz: &[u8], tar: &[u8]) {
        let key = format!("extract-1 {name}");
        let r = self.snap("Prepare", Enc::new().str(2, &key).str(3, parent));
        let r = r.unwrap();
        let mounts = Msg::parse(&r).unwrap();
        let mount = mounts.bytes(1);
        let m = Enc::new().msg(1, self.blob(tar_gz)).item(2, mount);
        let r = self
            .call("/containerd.services.diff.v1.Diff/Apply", m)
            .unwrap();
        let applied = Msg::parse(&r).unwrap();
        let applied = applied.msg(1).unwrap();
        assert_eq!(
            applied.str(2),
            format!("sha256:{}", hex(&sha256_bytes(tar)))
        );
        assert_eq!(applied.num(3), tar.len() as u64);
        let labels = BTreeMap::from([("l".to_string(), name.to_string())]);
        let m = Enc::new().str(2, name).str(3, &key).map(4, &labels);
        self.snap("Commit", m).unwrap();
    }
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(b).unwrap();
    z.finish().unwrap()
}

fn tar_of(name: &str, data: &[u8]) -> Vec<u8> {
    let mut t = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    t.append_data(&mut h, name, data).unwrap();
    let mut t = t.into_inner().unwrap();
    t.resize(t.len() + 10240, 0); // padding that no tar reader looks at
    t
}

fn code<T: std::fmt::Debug>(r: Res<T>) -> u32 {
    r.unwrap_err().0
}

#[test]
fn snapshotter() {
    let s = Snapshotter::new();
    let (a, b) = (tar_of("a", b"one"), tar_of("b", b"three"));
    s.unpack("A", "", &gzip(&a), &a);
    s.unpack("B", "A", &gzip(&b), &b);
    s.unpack("B2", "A", &gzip(&b), &b); // the same layer again is not unpacked again
    let key = |k: &str| Enc::new().str(2, k);
    let info = |k: &str| {
        let r = s.snap("Stat", key(k)).unwrap();
        let m = Msg::parse(&r).unwrap();
        let i = m.msg(1).unwrap();
        let labels = i.map(6).unwrap().into_values().collect::<Vec<_>>();
        (i.str(1), i.str(2), i.num(3), labels)
    };
    assert_eq!(
        info("B"),
        ("B".into(), "A".into(), 3, vec!["B".to_string()])
    );
    assert_eq!(code(s.snap("Stat", key("extract-1 B"))), NOT_FOUND);
    let r = s.snap("Usage", key("B")).unwrap();
    assert_eq!(Msg::parse(&r).unwrap().num(1), 5);

    // a container's snapshot: the image record has its layers, bottom first
    let r = s.snap("Prepare", key("c").str(3, "B")).unwrap();
    let r = Msg::parse(&r).unwrap();
    let m = r.msg(1).unwrap();
    assert_eq!(m.str(1), "winlinux");
    let store = Store::new(m.str(2)).unwrap();
    let id = m.str(4).strip_prefix("snapshot=").unwrap().to_string();
    let rec = engine_vfs::load_image(&store, &format!("snap-{id}")).unwrap();
    let digest = |t: &[u8]| format!("sha256:{}", hex(&sha256_bytes(&gzip(t))));
    assert_eq!(rec["layers"], json!([digest(&a), digest(&b)]));
    let ov = engine_vfs::mount_container(&store, &rec, &id).unwrap();
    let root = ov.readdir(&ov.walk(&[]).unwrap()).unwrap();
    let names: Vec<_> = root.iter().map(|(n, _)| &n[..]).collect();
    assert_eq!(names, [b"a", b"b"]);
    drop(ov);

    assert_eq!(code(s.snap("Prepare", key("c"))), ALREADY_EXISTS);
    assert_eq!(code(s.snap("Prepare", key("d").str(3, "nope"))), NOT_FOUND);
    assert_eq!(
        code(s.snap("Prepare", key("d").str(3, "c"))),
        INVALID_ARGUMENT
    );
    assert_eq!(code(s.snap("Remove", key("B"))), FAILED_PRECONDITION);
    assert_eq!(code(s.snap("Commit", key("C").str(3, "c"))), UNIMPLEMENTED);
    assert_eq!(code(s.snap("Nope", key("c"))), UNIMPLEMENTED);
    // another differ's mount
    let other = Enc::new().str(1, "windows-layer");
    let m = Enc::new().msg(1, s.blob(b"x")).msg(2, other);
    let path = "/containerd.services.diff.v1.Diff/Apply";
    assert_eq!(code(s.call(path, m)), UNIMPLEMENTED);

    // labels, by a mask
    let l = |k: &str, v: &str| BTreeMap::from([(k.to_string(), v.to_string())]);
    let i = Enc::new().str(1, "c").map(6, &l("x", "y"));
    let m = Enc::new().msg(2, i).msg(3, Enc::new().str(1, "labels.x"));
    s.snap("Update", m).unwrap();
    assert_eq!(info("c").3, ["y"]);

    // all of it is still there after a restart
    let again = Snapshots::open(store.clone(), PathBuf::new()).unwrap();
    let list = "/containerd.services.snapshots.v1.Snapshots/List";
    let r = again.handle(list, b"").unwrap();
    assert_eq!(Msg::parse(&r).unwrap().all(1).count(), 4);

    let db = |t: &[u8]| store.layer_db_path(&digest(t)["sha256:".len()..]);
    for k in ["c", "B"] {
        s.snap("Remove", key(k)).unwrap();
    }
    assert!(db(&b).exists()); // B2
    for k in ["B2", "A"] {
        s.snap("Remove", key(k)).unwrap();
    }
    assert!(!store.container_dir(&id).exists());
    assert_eq!(
        std::fs::read_dir(store.root.join("layers"))
            .unwrap()
            .count(),
        0
    );
    s.snap("Cleanup", Enc::new()).unwrap();
    assert!(!store.blob_path(&sha256_bytes(b"one")).exists());
    let _ = std::fs::remove_dir_all(&s.dir);
}

/// A pipe as containerd's client makes it: gives `input`, or collects what comes.
fn stdio(name: &str, input: Option<&[u8]>) -> impl FnOnce() -> Vec<u8> {
    let (name, input) = (name.to_string(), input.map(<[u8]>::to_vec));
    let (tx, rx) = mpsc::channel();
    let t = background(async move {
        let mut p = pipe::bind(&name).unwrap();
        tx.send(()).unwrap();
        p.connect().await.unwrap();
        let mut out = Vec::new();
        match input {
            Some(i) => p.write_all(&i).await.unwrap(),
            None => drop(p.read_to_end(&mut out).await), // an error: the other side closed
        }
        out
    });
    rx.recv().unwrap();
    t
}

/// Topics and bodies.
type Events = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct Ctr {
    s: Snapshotter,
    events: String,
    log: Events,
}

struct Container<'a> {
    c: &'a Ctr,
    id: String,
    shim: String,
    bundle: PathBuf,
}

impl Ctr {
    fn new() -> Ctr {
        let s = Snapshotter::new();
        // alpine from the default store
        let store = Store::open_default().unwrap();
        let rec = engine_vfs::load_image(&store, "alpine:3.20").unwrap();
        let layer = rec["layers"][0].as_str().unwrap();
        let db = store.layer_db_path(&layer["sha256:".len()..]);
        let layer = engine_vfs::layer::Layer::open_ro(&db).unwrap();
        let mut t = Vec::new();
        engine_vfs::pack::export_layer(&store, &layer, &mut t).unwrap();
        s.unpack("alpine", "", &gzip(&t), &t);
        let events = pipe_name("events");
        let log = Events::default();
        let (l, name) = (log.clone(), events.clone());
        let h: Arc<Handler> = Arc::new(move |path: &str, body: &[u8]| {
            assert_eq!(path, "/containerd.services.events.ttrpc.v1.Events/Forward");
            let m = Msg::parse(body)?;
            let e = m.msg(1)?;
            assert_eq!(e.str(2), "ns");
            let any = e.msg(4)?;
            assert!(any.str(1).starts_with("containerd.events.Task"));
            l.lock().unwrap().push((e.str(3), any.bytes(2).to_vec()));
            Ok(vec![])
        });
        let _ = background(async move {
            let first = pipe::bind(&name).unwrap();
            let client = |c| drop(tokio::spawn(ttrpc::serve(c, h.clone())));
            pipe::accept(first, &name, client).await
        });
        Ctr { s, events, log }
    }

    /// Shim and task for a container; `io` as in the request (stdin, stdout, stderr).
    fn create(&self, process: Value, tty: bool, io: [&str; 3]) -> Container<'_> {
        let id = unique("c");
        let prepare = Enc::new().str(2, &id).str(3, "alpine");
        let mounts = self.s.snap("Prepare", prepare).unwrap();
        let bundle = self.s.dir.join("bundles").join(&id);
        std::fs::create_dir_all(&bundle).unwrap();
        let spec = json!({"process": process, "windows": {}, "root": {"path": ""}});
        std::fs::write(bundle.join("config.json"), spec.to_string()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_containerd-shim-winlinux-v1"))
            .args(["-namespace", "ns", "-address", "x", "-publish-binary", "x"])
            .args(["-id", &id, "start"])
            .env("TTRPC_ADDRESS", &self.events)
            .env("MAX_SHIM_VERSION", "2")
            .current_dir(&bundle)
            .stdin(Stdio::null())
            .output() // ends only if nobody inherited its stdout
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            (&r["version"], &r["protocol"]),
            (&json!(2), &json!("ttrpc"))
        );
        let shim = r["address"].as_str().unwrap().to_string();
        let c = Container {
            c: self,
            id,
            shim,
            bundle,
        };
        let m = c.me().str(2, &c.bundle.to_string_lossy());
        let m = m.item(3, Msg::parse(&mounts).unwrap().bytes(1));
        let m = m
            .num(4, tty.into())
            .str(5, io[0])
            .str(6, io[1])
            .str(7, io[2]);
        let r = c.call("Create", m).unwrap();
        assert_ne!(Msg::parse(&r).unwrap().num(1), 0);
        c
    }

    fn topics(&self, id: &str) -> Vec<String> {
        let log = self.log.lock().unwrap();
        let of = |b: &[u8]| Msg::parse(b).unwrap().str(1) == id;
        log.iter()
            .filter(|e| of(&e.1))
            .map(|e| e.0.clone())
            .collect()
    }
}

impl Container<'_> {
    fn me(&self) -> Enc {
        Enc::new().str(1, &self.id)
    }

    fn call(&self, method: &str, m: Enc) -> Res<Vec<u8>> {
        ttrpc::request(&self.shim, "containerd.task.v2.Task", method, &m.0)
    }

    fn wait(&self, exec: &str) -> u64 {
        let r = self.call("Wait", self.me().str(2, exec)).unwrap();
        Msg::parse(&r).unwrap().num(1)
    }

    fn status(&self, exec: &str) -> u64 {
        let r = self.call("State", self.me().str(2, exec)).unwrap();
        Msg::parse(&r).unwrap().num(4)
    }

    /// Deletes the task, waits for the end of the shim, removes the snapshot.
    fn finish(self) {
        self.call("Delete", self.me()).unwrap();
        assert_eq!(code(self.call("State", self.me())), NOT_FOUND);
        self.call("Shutdown", self.me()).unwrap();
        std::fs::remove_dir_all(&self.bundle).unwrap(); // nobody's working directory
        let t = Instant::now();
        while Path::new(&self.shim).exists() {
            assert!(t.elapsed() < Duration::from_secs(10), "the shim stays");
            std::thread::sleep(Duration::from_millis(20));
        }
        let key = Enc::new().str(2, &self.id);
        self.c.s.snap("Remove", key).unwrap();
    }
}

/// After a failure the shim must not stay: it would keep the output of `cargo test` open.
impl Drop for Container<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.call("Kill", self.me().num(3, 9));
            let _ = self.call("Wait", self.me());
            let _ = self.call("Delete", self.me());
            let _ = self.call("Shutdown", self.me());
        }
    }
}

fn sh(script: &str) -> Value {
    json!({"args": ["/bin/sh", "-c", script], "cwd": "/", "env": ["PATH=/bin:/usr/bin", "V=1 2"]})
}

#[test]
#[ignore = "needs alpine:3.20 and WINLINUX_EXE"]
fn containers() {
    let ctr = Ctr::new();
    let term = |c: &Container, exec: &str, sig: u64| {
        let m = c.me().str(2, exec).num(3, sig);
        c.call("Kill", m)
    };

    // output, exit code, input through a pipe, all events
    let [i, o, e] = ["i", "o", "e"].map(pipe_name);
    let text = "line\n".repeat(50_000);
    let give = stdio(&i, Some(text.as_bytes()));
    let (out, err) = (stdio(&o, None), stdio(&e, None));
    let c = ctr.create(
        sh("echo ok \"$V\"; wc -l; echo no >&2; exit 7"),
        false,
        [&i, &o, &e],
    );
    assert_eq!(c.status(""), 1);
    c.call("Start", c.me()).unwrap();
    assert_eq!(c.wait(""), 7);
    assert_eq!(c.status(""), 3);
    give();
    assert_eq!(String::from_utf8(out()).unwrap(), "ok 1 2\n50000\n");
    assert_eq!(err(), b"no\n");
    assert_eq!(code(term(&c, "", 9)), NOT_FOUND);
    let id = c.id.clone();
    c.finish();
    let topics = ["create", "start", "exit", "delete"].map(|t| format!("/tasks/{t}"));
    assert_eq!(ctr.topics(&id), topics);

    // several containers; signals; exec with input, exit code and signals
    let sleep = "trap 'exit 3' TERM; echo up; while :; do sleep 0.1; done";
    let cs = [0, 1, 2].map(|_| ctr.create(sh(sleep), false, ["", "", ""]));
    for c in &cs {
        c.call("Start", c.me()).unwrap();
    }
    let exec = |c: &Container, id: &str, tty: bool, io: [&str; 3], p: Value| {
        let m = c.me().str(2, id).num(3, tty.into());
        let m = m.str(4, io[0]).str(5, io[1]).str(6, io[2]);
        let m = m.any(
            7,
            "types.containerd.io/opencontainers/runtime-spec/1/Process",
            p.to_string().as_bytes(),
        );
        c.call("Exec", m).unwrap();
        c.call("Start", c.me().str(2, id)).unwrap();
    };
    let [i, o] = ["i", "o"].map(pipe_name);
    let (give, out) = (stdio(&i, Some(b"hello\n")), stdio(&o, None));
    exec(
        &cs[0],
        "x1",
        false,
        [&i, &o, ""],
        sh("cat; hostname; exit 5"),
    );
    assert_eq!(cs[0].wait("x1"), 5);
    give();
    let out = String::from_utf8(out()).unwrap();
    assert!(
        out.starts_with("hello\n") && out.len() == "hello\n".len() + 13,
        "{out}"
    );
    cs[0].call("Delete", cs[0].me().str(2, "x1")).unwrap();
    exec(&cs[0], "x2", false, ["", "", ""], sh("exec sleep 100"));
    exec(&cs[0], "x3", false, ["", "", ""], sh("exec sleep 100"));
    let pids = cs[0].call("Pids", cs[0].me()).unwrap();
    assert!(Msg::parse(&pids).unwrap().all(1).count() >= 1);
    let end = |x: &str, sig| {
        if let Err(e) = term(&cs[0], x, sig) {
            panic!("{x} ended with {}: {e:?}", cs[0].wait(x));
        }
    };
    end("x2", 15);
    assert_eq!(cs[0].wait("x2"), 143);
    assert_eq!(cs[0].status("x3"), 2);
    end("x3", 9);
    assert_eq!(cs[0].wait("x3"), 137);
    assert_eq!(code(cs[0].call("Delete", cs[0].me())), FAILED_PRECONDITION);

    // a terminal with a size
    let [i, o] = ["i", "o"].map(pipe_name);
    let (give, out) = (
        stdio(&i, Some(b"echo $((6*7))\nstty size\nexit 4\n")),
        stdio(&o, None),
    );
    let p = json!({"args": ["/bin/sh"], "cwd": "/", "consoleSize": {"height": 33, "width": 101}});
    exec(&cs[1], "t", true, [&i, &o, ""], p);
    let m = cs[1].me().str(2, "t").num(3, 101).num(4, 33);
    cs[1].call("ResizePty", m).unwrap();
    assert_eq!(cs[1].wait("t"), 4);
    give();
    let out = String::from_utf8(out()).unwrap();
    assert!(out.contains("\n42\r\n"), "{out:?}");

    term(&cs[0], "", 15).unwrap();
    term(&cs[1], "", 9).unwrap();
    assert_eq!((cs[0].wait(""), cs[1].wait("")), (3, 137));
    assert_eq!(cs[2].status(""), 2);
    term(&cs[2], "", 9).unwrap();
    cs[2].wait("");
    for c in cs {
        c.finish();
    }

    // CloseIO ends the input though the client keeps its pipe; never started; hooks
    let i = pipe_name("i");
    let (tx, rx) = mpsc::channel::<()>();
    let name = i.clone();
    let hold = std::thread::spawn(move || {
        let rt = shim::runtime().unwrap();
        let p = rt.block_on(async { pipe::bind(&name).unwrap() });
        tx.send(()).unwrap();
        rt.block_on(async { p.connect().await.unwrap() });
        std::thread::sleep(Duration::from_secs(20));
    });
    rx.recv().unwrap();
    let c = ctr.create(sh("cat; exit 6"), false, [&i, "", ""]);
    c.call("Start", c.me()).unwrap();
    c.call("CloseIO", c.me().num(3, 1)).unwrap();
    assert_eq!(c.wait(""), 6);
    c.finish();
    drop(hold);
    let c = ctr.create(sh("true"), false, ["", "", ""]);
    term(&c, "", 9).unwrap();
    assert_eq!(c.wait(""), 137);
    c.finish();
    let _ = std::fs::remove_dir_all(&ctr.s.dir);
}
