//! `docker build` as clients do it by default: BuildKit's gRPC services on upgraded connections.
//! On `POST /session` the client serves its files, secrets and passwords to us; on
//! `POST /grpc` it asks for the build. `build.rs` does the work and its steps become
//! BuildKit's progress. Messages: control.proto, gateway.proto, filesync.proto and upload.proto
//! of moby/buildkit, wire.proto and stat.proto of tonistiigi/fsutil.
use crate::api::{Resp::*, *};
use crate::build::{self, Job, Say, make, text_file};
use crate::http::Req;
use crate::images::rec_id;
use crate::state::*;
use ::http::{HeaderMap, Request, Response};
use bytes::{Bytes, BytesMut};
use containerd_winlinux::grpc::{frame, unframe};
use containerd_winlinux::pb::{Enc, Msg};
use containerd_winlinux::{INTERNAL, INVALID_ARGUMENT, NOT_FOUND, Res};
use containerd_winlinux::{Status, UNIMPLEMENTED, fail};
use engine_vfs::creds::Auth;
use engine_vfs::inode::*;
use engine_vfs::pack::{self, Cleanup, Unpacked};
use engine_vfs::store::{hex, sha256_bytes};
use h2::{RecvStream, SendStream};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::future::{Future, poll_fn};
use std::io::{self, Read, Write};
use std::pin::pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};
use tar::EntryType::{self, Directory, Link, Regular, Symlink};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::Handle;
use tokio::sync::watch;

const H2C: &str = "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
const UNKNOWN: u32 = 2;
/// How long one connection of a client waits for what another one brings.
const PATIENCE: Duration = Duration::from_secs(10);

fn failed<E: ToString>(e: E) -> Status {
    Status(INTERNAL, e.to_string())
}

/// Things that connections register under an id and other connections wait for.
struct Desk<T>(Mutex<Vec<(String, T)>>, Condvar);

impl<T: Clone> Desk<T> {
    const fn new() -> Desk<T> {
        Desk(Mutex::new(Vec::new()), Condvar::new())
    }
    fn put(&self, id: &str, t: T) {
        lock(&self.0).push((id.to_string(), t));
        self.1.notify_all();
    }
    fn get(&self, id: &str) -> Res<T> {
        let there = |v: &[(String, T)]| v.iter().rev().find(|(k, _)| k == id).map(|e| e.1.clone());
        let v = lock(&self.0);
        let r = self
            .1
            .wait_timeout_while(v, PATIENCE, |v| there(v).is_none());
        let (v, _) = r.unwrap_or_else(|e| e.into_inner());
        there(&v).ok_or_else(|| Status(NOT_FOUND, format!("no session or build {id}")))
    }
}

static SESSIONS: Desk<Session> = Desk::new();
static BUILDS: Desk<Arc<Build>> = Desk::new();

/// Upgrades `conn` to HTTP/2 and runs `f` on it, until `f` ends.
fn upgrade<F: Future>(
    req: &mut Req,
    conn: &mut Conn,
    f: impl FnOnce(DuplexStream) -> F,
) -> io::Result<Resp> {
    if !req.header("upgrade").eq_ignore_ascii_case("h2c") {
        return err(400, "this needs an upgrade to h2c");
    }
    conn.write_all(H2C.as_bytes())?;
    conn.flush()?;
    let rt = tokio::runtime::Builder::new_current_thread().build()?;
    let (ours, theirs) = tokio::io::duplex(1 << 18);
    let (mut from, mut to) = tokio::io::split(theirs);
    let (mut rd, mut wr) = (conn.dup()?, conn.dup()?);
    let (h, pre) = (rt.handle().clone(), std::mem::take(&mut req.pre));
    std::thread::spawn(move || {
        let mut ok = h.block_on(to.write_all(&pre)).is_ok();
        let mut b = vec![0; 1 << 16];
        while ok && let Ok(n @ 1..) = rd.read(&mut b) {
            ok = h.block_on(to.write_all(&b[..n])).is_ok();
        }
        let _ = h.block_on(to.shutdown());
    });
    let h = rt.handle().clone();
    std::thread::spawn(move || {
        let mut b = vec![0; 1 << 16];
        while let Ok(n @ 1..) = h.block_on(from.read(&mut b)) {
            if wr.write_all(&b[..n]).and_then(|_| wr.flush()).is_err() {
                break;
            }
        }
        wr.finish();
    });
    rt.block_on(f(ours));
    rt.shutdown_background(); // drops the calls that still wait; a build sees `gone`
    Ok(Done)
}

// ------------------------------------------------------------ the client's services

/// `POST /session`: we are the gRPC client on this connection.
pub fn session(req: &mut Req, conn: &mut Conn) -> io::Result<Resp> {
    let id = req.header("x-docker-expose-session-uuid").to_string();
    if id.is_empty() {
        return err(400, "no session id");
    }
    upgrade(req, conn, |io| async move {
        let mut b = h2::client::Builder::new();
        b.initial_window_size(1 << 20)
            .initial_connection_window_size(1 << 22);
        let Ok((send, c)) = b.handshake::<_, Bytes>(io).await else {
            return;
        };
        let h = Handle::current();
        SESSIONS.put(&id, Session { h, send });
        let _ = c.await;
        lock(&SESSIONS.0).retain(|(k, _)| *k != id);
    })
}

/// Its calls block: not for the threads of a runtime.
#[derive(Clone)]
struct Session {
    h: Handle,
    send: h2::client::SendRequest<Bytes>,
}

/// One call to the client.
struct Call {
    h: Handle,
    tx: SendStream<Bytes>,
    head: Option<h2::client::ResponseFuture>,
    rx: Option<RecvStream>,
    buf: BytesMut,
}

impl Session {
    fn open(&self, path: &str, meta: &[(&str, &str)]) -> Res<Call> {
        let mut r = Request::post(format!("http://localhost{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers");
        for (k, v) in meta {
            r = r.header(*k, *v);
        }
        let r = r.body(()).map_err(failed)?;
        let send = self.send.clone();
        let open = async { send.ready().await?.send_request(r, false) };
        let (head, tx) = self.h.block_on(open).map_err(failed)?;
        Ok(Call {
            h: self.h.clone(),
            tx,
            head: Some(head),
            rx: None,
            buf: BytesMut::new(),
        })
    }

    fn unary(&self, path: &str, m: Enc) -> Res<Bytes> {
        let mut c = self.open(path, &[])?;
        c.send(m, true)?;
        let r = c.recv()?;
        while c.recv()?.is_some() {} // the status comes last
        r.ok_or_else(|| Status(INTERNAL, format!("{path}: no answer")))
    }

    /// The directory the client calls `name`, as far as the patterns let it through.
    fn directory(
        &self,
        store: &engine_vfs::Store,
        name: &str,
        include: &[String],
        exclude: &[String],
    ) -> Res<Unpacked> {
        let mut meta = vec![("dir-name", name)];
        let lists = [
            ("include-patterns", "include-patterns-encoded", include),
            ("exclude-patterns", "exclude-patterns-encoded", exclude),
        ];
        let lists = lists.map(|(k, flag, l)| {
            let encode = !l
                .iter()
                .all(|p| p.bytes().all(|b| (b' '..=b'~').contains(&b)));
            let l = l.iter().map(|p| if encode { escape(p) } else { p.clone() });
            (k, encode.then_some(flag), l.collect::<Vec<_>>())
        });
        for (k, flag, l) in &lists {
            meta.extend(l.iter().map(|p| (*k, p.as_str())));
            meta.extend(flag.map(|f| (f, "1")));
        }
        let mut c = self.open("/moby.filesync.v1.FileSync/DiffCopy", &meta)?;
        let tmp = Cleanup(store.tmp_path("sync"));
        let mut tar = tar::Builder::new(io::BufWriter::new(File::create(&tmp.0)?));
        let mut stats = Vec::new();
        while let (_, Some(s)) = c.packet(STAT)? {
            stats.push(s);
        }
        let mut wanted = VecDeque::new();
        for (id, s) in stats.iter().enumerate() {
            let s = Msg::parse(s)?;
            if kind(&s) == Some(Regular) && s.num(5) > 0 {
                wanted.push_back((id as u64, s.num(5)));
            }
        }
        let asked = HashMap::new();
        let mut files = Files {
            c: &mut c,
            wanted,
            asked,
            ahead: 0,
        };
        for (id, s) in stats.iter().enumerate() {
            files.add(&mut tar, id as u64, &Msg::parse(s)?)?;
        }
        tar.into_inner()?.flush()?;
        c.send(Enc::new().num(1, FIN), false)?;
        while c.recv()?.is_some() {}
        Ok(Unpacked::new(store, File::open(&tmp.0)?)?)
    }
}

/// Like Go's url.QueryEscape, for metadata that is not ASCII.
fn escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// types of fsutil's packets
const STAT: u64 = 0;
const REQ: u64 = 1;
const DATA: u64 = 2;
const FIN: u64 = 3;
const ERR: u64 = 4;

impl Call {
    fn send(&mut self, m: Enc, last: bool) -> Res<()> {
        self.tx.send_data(frame(&m.0).into(), last).map_err(failed)
    }

    /// The next message; none when the call has ended well.
    fn recv(&mut self) -> Res<Option<Bytes>> {
        loop {
            if let Some((h, _)) = self.buf.split_at_checked(5) {
                let n = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
                if h[0] != 0 || n > 64 << 20 {
                    return fail(INTERNAL, "a message is compressed or too large");
                }
                if self.buf.len() >= 5 + n {
                    let _ = self.buf.split_to(5);
                    return Ok(Some(self.buf.split_to(n).freeze()));
                }
            }
            if let Some(head) = self.head.take() {
                let r = self.h.block_on(head).map_err(failed)?;
                if r.headers().contains_key("grpc-status") {
                    ended(r.headers())?;
                    return Ok(None);
                }
                self.rx = Some(r.into_body());
            }
            let Some(rx) = &mut self.rx else {
                return Ok(None);
            };
            let Some(d) = self.h.block_on(rx.data()) else {
                let t = self.h.block_on(rx.trailers()).map_err(failed)?;
                self.rx = None;
                ended(&t.unwrap_or_default())?;
                return Ok(None);
            };
            let d = d.map_err(failed)?;
            let r = rx.flow_control().release_capacity(d.len());
            r.map_err(failed)?;
            self.buf.extend_from_slice(&d);
        }
    }

    /// File number and contents of the next packet, which must have the type `ty`; no
    /// contents at the end of the list (STAT) or file (DATA).
    fn packet(&mut self, ty: u64) -> Res<(u64, Option<Bytes>)> {
        let Some(b) = self.recv()? else {
            return fail(INTERNAL, "the client stopped sending files");
        };
        let p = Msg::parse(&b)?;
        match p.num(1) {
            ERR => fail(UNKNOWN, format!("client: {}", p.str(4))),
            t if t == ty => {
                let m = p.bytes(if ty == STAT { 2 } else { 4 });
                Ok((p.num(3), (!m.is_empty()).then(|| b.slice_ref(m))))
            }
            t => fail(INTERNAL, format!("unexpected packet type {t}")),
        }
    }
}

/// What a Stat message describes; none for devices, sockets and pipes.
fn kind(s: &Msg) -> Option<EntryType> {
    let bit = |go: u32| s.num(2) >> go & 1 != 0; // Go's file mode bits
    match () {
        _ if bit(31) => Some(Directory),
        _ if bit(27) => Some(Symlink),
        _ if [21, 24, 25, 26].into_iter().any(bit) => None,
        _ if !s.bytes(7).is_empty() => Some(Link),
        _ => Some(Regular),
    }
}

/// Files on their way: several are asked for at once, and come interleaved.
struct Files<'a> {
    c: &'a mut Call,
    /// Number and size of those to ask for yet.
    wanted: VecDeque<(u64, u64)>,
    /// What has come of the others, and whether that is all.
    asked: HashMap<u64, (VecDeque<Bytes>, bool)>,
    /// Their total size.
    ahead: u64,
}

impl Files<'_> {
    /// Adds the file number `id`, described by the Stat message `s`, to `tar`.
    fn add(&mut self, tar: &mut tar::Builder<impl Write>, id: u64, s: &Msg) -> Res<()> {
        let Some(ty) = kind(s) else { return Ok(()) };
        let (mode, nanos) = (s.num(2), s.num(6) as i64);
        let bit = |go: u32, linux: u32| if mode >> go & 1 != 0 { linux } else { 0 };
        let n = Inode {
            mode: mode as u32 & 0o777 | bit(23, 0o4000) | bit(22, 0o2000) | bit(20, 0o1000),
            uid: s.num(3) as u32,
            gid: s.num(4) as u32,
            size: s.num(5),
            mtime: nanos.div_euclid(1_000_000_000),
            mtime_nsec: nanos.rem_euclid(1_000_000_000) as u32,
            ..Default::default()
        };
        let (path, link) = (s.bytes(1), s.bytes(7));
        if ty != Regular || n.size == 0 {
            return Ok(pack::entry(tar, path, &n, ty, link, &mut io::empty())?);
        }
        while let Some(&(id, size)) = self.wanted.front()
            && (self.asked.is_empty() || self.asked.len() < 64 && self.ahead + size < 8 << 20)
        {
            self.c.send(Enc::new().num(1, REQ).num(3, id), false)?;
            self.asked.insert(id, Default::default());
            self.ahead += size;
            self.wanted.pop_front();
        }
        let mut body = Body(self, id);
        // a file that changed its size meanwhile must not spoil the archive
        let mut fixed = (&mut body).chain(io::repeat(0)).take(n.size);
        pack::entry(tar, path, &n, ty, link, &mut fixed)?;
        io::copy(&mut body, &mut io::sink())?;
        self.asked.remove(&id);
        self.ahead -= n.size;
        Ok(())
    }
}

/// The data of a file that was asked for.
struct Body<'a, 'b>(&'a mut Files<'b>, u64);

impl Read for Body<'_, '_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let unknown = || io::Error::other("the client sent a file nobody asked for");
        loop {
            let (data, all) = self.0.asked.get_mut(&self.1).ok_or_else(unknown)?;
            if let Some(b) = data.front_mut() {
                let n = out.len().min(b.len());
                out[..n].copy_from_slice(&b.split_to(n));
                if b.is_empty() {
                    data.pop_front();
                }
                return Ok(n);
            }
            if *all {
                return Ok(0);
            }
            let (id, b) = self.0.c.packet(DATA).map_err(|e| io::Error::other(e.1))?;
            let (data, all) = self.0.asked.get_mut(&id).ok_or_else(unknown)?;
            match b {
                Some(b) => data.push_back(b),
                None => *all = true,
            }
        }
    }
}

/// What a finished call says in its headers or trailers.
fn ended(h: &HeaderMap) -> Res<()> {
    let get = |k| h.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    match get("grpc-status").parse() {
        Ok(0) => Ok(()),
        c => {
            let msg = crate::http::pct_decode(get("grpc-message"), false);
            fail(c.unwrap_or(UNKNOWN), msg)
        }
    }
}

// ------------------------------------------------------------ builds

/// What a build answers: `containerimage.digest` and so on.
type Outcome = BTreeMap<String, String>;

struct Build {
    id: String,
    session: String,
    tags: Vec<String>,
    st: Mutex<Progress>,
    /// Changes with `st`.
    turn: watch::Sender<()>,
}

struct Progress {
    /// Encoded StatusResponse messages.
    events: Vec<Bytes>,
    steps: usize,
    step: Option<Step>,
    outcome: Outcome,
    end: Option<(Instant, Res<Outcome>)>,
    /// The client has gone.
    gone: bool,
}

#[derive(Clone)]
struct Step {
    digest: String,
    name: String,
    started: SystemTime,
    cached: bool,
}

impl Build {
    /// Of a Control.SolveRequest.
    fn new(m: &Msg) -> Res<Arc<Build>> {
        let mut out: Vec<(String, BTreeMap<String, String>)> = Vec::new();
        for e in m.all(13) {
            let e = Msg::parse(e)?;
            out.push((e.str(1), e.map(2)?));
        }
        if out.is_empty() {
            out.push((m.str(3), m.map(4)?));
        }
        let mut tags = Vec::new();
        for (ty, attrs) in &out {
            if !matches!(ty.as_str(), "" | "moby" | "image") {
                let why =
                    format!("winlinux cannot write a build's output as {ty:?}, only as image");
                return fail(UNIMPLEMENTED, why);
            }
            let names = attrs.get("name").map_or("", |n| n.as_str()).split(',');
            tags.extend(names.filter(|n| !n.is_empty()).map(str::to_string));
        }
        let b = Arc::new(Build {
            id: m.str(1),
            session: m.str(5),
            tags,
            st: Mutex::new(Progress {
                events: vec![],
                steps: 0,
                step: None,
                outcome: Outcome::new(),
                end: None,
                gone: false,
            }),
            turn: watch::Sender::new(()),
        });
        // `Status` may ask for a build that has just ended
        lock(&BUILDS.0).retain(|(_, b)| {
            let end = lock(&b.st).end.as_ref().map(|e| e.0);
            end.is_none_or(|t| t.elapsed() < Duration::from_secs(60))
        });
        BUILDS.put(&b.id, b.clone());
        Ok(b)
    }

    fn change<T>(&self, f: impl FnOnce(&mut Progress) -> T) -> T {
        let r = f(&mut lock(&self.st));
        self.turn.send_replace(());
        r
    }

    /// Ends the current step and begins the next one, if there is one.
    fn step(&self, name: Option<&str>, error: &str) {
        self.change(|p| {
            if let Some(s) = p.step.take() {
                p.vertex(&s, true, error);
            }
            if let Some(name) = name {
                p.steps += 1;
                let id = sha256_bytes(format!("{}\0{}", self.id, p.steps).as_bytes());
                let s = Step {
                    digest: format!("sha256:{}", hex(&id)),
                    name: name.to_string(),
                    started: SystemTime::now(),
                    cached: false,
                };
                p.vertex(&s, false, "");
                p.step = Some(s);
            }
        })
    }

    fn log(&self, data: &[u8]) {
        self.change(|p| {
            let Some(s) = &p.step else { return };
            let l = Enc::new().str(1, &s.digest).time(2, SystemTime::now());
            let l = l.num(3, 1).bytes(4, data);
            p.events.push(Enc::new().msg(3, l).0.into());
        })
    }

    fn say(&self, s: Say) -> Result<(), String> {
        match s {
            Say::Step(Some(n), all, text) => self.step(Some(&format!("[{n}/{all}] {text}")), ""),
            Say::Step(None, _, text) => self.step(Some(&format!("[onbuild] {text}")), ""),
            Say::Cached => self.change(|p| p.step.iter_mut().for_each(|s| s.cached = true)),
            Say::Log(b) => self.log(b),
            Say::Running(_) | Say::Made(_) | Say::Idle => {}
        }
        match lock(&self.st).gone {
            true => Err("client gone".into()),
            false => Ok(()),
        }
    }

    fn end(&self, r: Res<Outcome>) {
        self.change(|p| {
            p.end.get_or_insert((Instant::now(), r));
        })
    }

    /// Runs the frontend `dockerfile.v0` with the options `opt`.
    fn run(&self, d: &Arc<Daemon>, frontend: &str, opt: &BTreeMap<String, String>) -> Res<Outcome> {
        let r = self.solve(d, frontend, opt);
        let error = r.as_ref().err().map_or("", |e| e.1.as_str());
        self.step(None, error);
        let r = r?;
        self.change(|p| p.outcome = r.clone());
        Ok(r)
    }

    fn solve(
        &self,
        d: &Arc<Daemon>,
        frontend: &str,
        opt: &BTreeMap<String, String>,
    ) -> Res<Outcome> {
        let o = |k: &str| opt.get(k).map_or("", |v| v.as_str());
        let below = |p: &str| -> BTreeMap<String, String> {
            let mine = opt
                .iter()
                .filter_map(|(k, v)| Some((k.strip_prefix(p)?, v)));
            mine.map(|(k, v)| (k.to_string(), v.clone())).collect()
        };
        if frontend != "dockerfile.v0" {
            return fail(UNIMPLEMENTED, format!("no frontend {frontend:?}"));
        }
        for (what, there) in [
            ("--check and --call", opt.contains_key("requestid")),
            ("--build-context", !below("context:").is_empty()),
        ] {
            if there {
                return fail(UNIMPLEMENTED, format!("winlinux cannot build with {what}"));
            }
        }
        let platform = o("platform");
        if build::arch(platform).is_err() {
            return fail(
                INVALID_ARGUMENT,
                format!("cannot build for {platform}, only for linux/amd64 or linux/arm64"),
            );
        }
        let s = SESSIONS.get(&self.session)?;
        self.step(Some("[internal] load build context"), "");
        let name = Some(o("filename"))
            .filter(|n| !n.is_empty())
            .unwrap_or("Dockerfile");
        let (ctx, src) = self.load(d, &s, opt, name)?;
        let Some(src) = src else {
            return fail(
                UNKNOWN,
                format!("failed to read dockerfile: {name}: no such file or directory"),
            );
        };
        let labels = below("label:")
            .into_iter()
            .map(|(k, v)| (k, Value::from(v)));
        let tags: Vec<&str> = self.tags.iter().map(|t| t.as_str()).collect();
        let job = Job {
            ctx,
            src: &src,
            target: o("target"),
            cache: !opt.contains_key("no-cache"),
            pull: o("image-resolve-mode") == "pull",
            args: below("build-arg:"),
            labels: labels.collect::<Map<_, _>>().into(),
            network: o("force-network-mode"),
            platform,
            hosts: {
                let l = o("add-hosts").split(',').filter(|h| !h.is_empty());
                l.map(|h| h.replacen('=', ":", 1)).collect()
            },
            tags: &tags,
            auth: &|registry| password(&s, registry),
            secret: &|id| {
                let ask = Enc::new().str(1, id);
                let r = s.unary("/moby.buildkit.secrets.v1.Secrets/GetSecret", ask);
                Some(Msg::parse(&r.ok()?).ok()?.bytes(1).to_vec())
            },
        };
        let (rec, names) = make(d, job, &mut |x| self.say(x)).map_err(|e| Status(UNKNOWN, e))?;
        self.step(Some("exporting to image"), "");
        for n in &names {
            self.log(format!("naming to {n}\n").as_bytes());
        }
        let id = rec_id(&rec).to_string();
        Ok(Outcome::from([
            ("containerimage.digest".into(), id.clone()),
            ("containerimage.config.digest".into(), id),
            ("image.name".into(), names.join(",")),
        ]))
    }

    /// The build context and the text of the Dockerfile.
    fn load(
        &self,
        d: &Daemon,
        s: &Session,
        opt: &BTreeMap<String, String>,
        name: &str,
    ) -> Res<(Unpacked, Option<String>)> {
        // `docker build -`: a tar on stdin
        if let Some(url) = opt.get("context") {
            let Some(path) = url.strip_prefix("http://buildkit-session") else {
                return fail(
                    UNIMPLEMENTED,
                    "building from a remote context is not supported",
                );
            };
            let tmp = Cleanup(d.store.tmp_path("upload"));
            let mut f = File::create(&tmp.0)?;
            let mut c = s.open("/moby.upload.v1.Upload/Pull", &[("urlpath", path)])?;
            while let Some(m) = c.recv()? {
                f.write_all(Msg::parse(&m)?.bytes(1))?;
            }
            drop(f);
            let ctx = Unpacked::new(&d.store, File::open(&tmp.0)?)?;
            let src = text_file(&ctx, name)?;
            return Ok((ctx, src));
        }
        let key = |k: &str, default: &'static str| opt.get(k).cloned().unwrap_or(default.into());
        let own = format!("{name}.dockerignore");
        let want = [name.to_string(), own.clone(), name.to_lowercase()];
        let files = s.directory(&d.store, &key("dockerfilekey", "dockerfile"), &want, &[])?;
        let mut src = text_file(&files, name)?;
        if src.is_none() && name == "Dockerfile" {
            src = text_file(&files, "dockerfile")?;
        }
        if src.is_none() {
            return Ok((files, None)); // do not load all of the context for nothing
        }
        let context = key("contextkey", "context");
        let ignore = match text_file(&files, &own)? {
            Some(t) => t,
            None => {
                let name = ".dockerignore";
                let f = s.directory(&d.store, &context, &[name.into()], &[])?;
                text_file(&f, name)?.unwrap_or_default()
            }
        };
        let ctx = s.directory(&d.store, &context, &[], &ignored(&ignore))?;
        Ok((ctx, src))
    }
}

impl Progress {
    fn vertex(&mut self, s: &Step, done: bool, error: &str) {
        let v = Enc::new().str(1, &s.digest).str(3, &s.name);
        let mut v = v.num(4, s.cached.into()).time(5, s.started);
        if done {
            v = v.time(6, SystemTime::now()).str(7, error);
        }
        self.events.push(Enc::new().msg(1, v).0.into());
    }
}

/// The login the client has for `registry`.
fn password(s: &Session, registry: &str) -> Auth {
    let ask = Enc::new().str(1, registry);
    let r = s.unary("/moby.filesync.v1.Auth/Credentials", ask);
    let r = r.and_then(|r| Msg::parse(&r).map(|m| (m.str(1), m.str(2))));
    match r {
        Ok((user, secret)) if !user.is_empty() => Auth::Basic(user, secret),
        Ok((_, token)) if !token.is_empty() => Auth::Identity(token),
        _ => Auth::Anonymous,
    }
}

/// The patterns of a .dockerignore file, as the client wants them.
fn ignored(text: &str) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines = text.lines().filter(|l| !l.starts_with('#')).map(str::trim);
    lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (not, p) = match l.strip_prefix('!') {
                Some(p) => ("!", p.trim()),
                None => ("", l),
            };
            let mut out: Vec<&str> = Vec::new();
            for c in p.split('/') {
                match c {
                    "" | "." => {}
                    ".." if out.last().is_some_and(|l| *l != "..") => {
                        out.pop();
                    }
                    c => out.push(c),
                }
            }
            let p = if out.is_empty() {
                ".".into()
            } else {
                out.join("/")
            };
            format!("{not}{p}")
        })
        .collect()
}

// ------------------------------------------------------------ our services

/// `POST /grpc`: we are the gRPC server on this connection.
pub fn grpc(d: &Arc<Daemon>, req: &mut Req, conn: &mut Conn) -> io::Result<Resp> {
    let d = d.clone();
    upgrade(req, conn, |io| async move {
        let Ok(mut c) = h2::server::handshake(io).await else {
            return;
        };
        while let Some(Ok((req, out))) = c.accept().await {
            tokio::spawn(answer(d.clone(), req, out));
        }
    })
}

async fn answer(
    d: Arc<Daemon>,
    req: Request<RecvStream>,
    mut out: h2::server::SendResponse<Bytes>,
) -> Result<(), h2::Error> {
    let path = req.uri().path().to_string();
    let id = req.headers().get("buildkit-controlapi-buildid");
    let id = id.and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let mut body = req.into_body();
    let mut buf = Vec::new();
    while let Some(b) = body.data().await {
        let b = b?;
        body.flow_control().release_capacity(b.len())?;
        buf.extend_from_slice(&b);
        if buf.len() > 64 << 20 {
            return Ok(());
        }
    }
    let mut head = Response::new(());
    let grpc = ::http::HeaderValue::from_static("application/grpc");
    head.headers_mut().insert("content-type", grpc);
    let mut tx = out.send_response(head, false)?;
    let r = match unframe(&buf) {
        None => fail(UNIMPLEMENTED, "not one uncompressed message"),
        Some(m) if path == "/moby.buildkit.v1.Control/Status" => status(m, &mut tx).await,
        Some(m) => {
            let mut work = pin!(unary(&d, &path, id, m.to_vec()));
            // ends when the client cancels, too
            let r = poll_fn(|cx| match tx.poll_reset(cx) {
                Poll::Ready(_) => Poll::Ready(None),
                Poll::Pending => work.as_mut().poll(cx).map(Some),
            });
            match r.await {
                None => return Ok(()),
                Some(Ok(m)) => tx.send_data(frame(&m).into(), false).map_err(failed),
                Some(Err(e)) => Err(e),
            }
        }
    };
    let (code, msg) = r.map_or_else(|e| (e.0, e.1), |_| (0, String::new()));
    let mut t = HeaderMap::new();
    t.insert("grpc-status", code.into());
    if let Ok(v) = containerd_winlinux::grpc::percent(&msg).parse() {
        t.insert("grpc-message", v);
    }
    tx.send_trailers(t)
}

/// Runs what blocks beside the connection's thread.
async fn aside<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    let r = tokio::task::spawn_blocking(f).await;
    r.unwrap_or_else(|e| fail(INTERNAL, e.to_string()))
}

async fn build_of(id: String) -> Res<Arc<Build>> {
    aside(move || BUILDS.get(&id)).await
}

/// `Control.Status`: the progress until the build ends.
async fn status(m: &[u8], tx: &mut SendStream<Bytes>) -> Res<()> {
    let b = build_of(Msg::parse(m)?.str(1)).await?;
    let mut turn = b.turn.subscribe();
    let mut sent = 0;
    loop {
        let (new, end) = {
            let p = lock(&b.st);
            (p.events[sent..].to_vec(), p.end.is_some())
        };
        sent += new.len();
        for e in new {
            tx.send_data(frame(&e).into(), false).map_err(failed)?;
        }
        if end {
            return Ok(());
        }
        turn.changed().await.map_err(failed)?;
    }
}

/// Tells a build that nobody waits for it any more.
struct Watch(Arc<Build>);
impl Drop for Watch {
    fn drop(&mut self) {
        self.0.change(|p| p.gone = true);
        self.0.end(fail(UNKNOWN, "client gone")); // unless it has ended
    }
}

async fn unary(d: &Arc<Daemon>, path: &str, id: String, m: Vec<u8>) -> Res<Vec<u8>> {
    let version = || {
        let v = env!("CARGO_PKG_VERSION");
        Enc::new().str(1, "winlinux").str(2, &format!("v{v}"))
    };
    let worker = || {
        let platform = |arch| Enc::new().str(1, arch).str(2, "linux");
        let w = Enc::new().str(1, "winlinux").msg(3, platform("amd64"));
        let w = w.msg(3, platform("arm64"));
        w.msg(5, version())
    };
    let (service, method) = path
        .trim_start_matches('/')
        .split_once('/')
        .unwrap_or_default();
    let msg = Msg::parse(&m)?;
    match (service, method) {
        ("moby.buildkit.v1.Control", "Info") => Ok(Enc::new().msg(1, version()).0),
        ("moby.buildkit.v1.Control", "ListWorkers") => Ok(Enc::new().msg(1, worker()).0),
        ("moby.buildkit.v1.Control", "Solve") => {
            let b = Watch(Build::new(&msg)?);
            let (frontend, opt) = (msg.str(6), msg.map(7)?);
            if !frontend.is_empty() {
                let (d, b) = (d.clone(), b.0.clone());
                aside(move || {
                    b.end(b.run(&d, &frontend, &opt));
                    Ok(())
                })
                .await?;
            }
            // else the client drives the build through the LLBBridge and calls `Return`
            let mut turn = b.0.turn.subscribe();
            loop {
                let end = lock(&b.0.st).end.as_ref().map(|e| e.1.clone());
                if let Some(r) = end {
                    return Ok(Enc::new().map(1, &r?).0);
                }
                turn.changed().await.map_err(failed)?;
            }
        }
        ("moby.buildkit.v1.frontend.LLBBridge", _) => {
            let b = build_of(id).await?;
            match method {
                "Ping" => {
                    let caps = ["solve.base", "solve.inlinereturn", "return", "returnmap"];
                    let caps = caps.iter().chain(&["proto.refarray", "gateway.evaluate"]);
                    let e = caps.fold(Enc::new(), |e, c| e.msg(1, Enc::new().str(1, c).num(2, 1)));
                    Ok(e.msg(3, worker()).0)
                }
                "Solve" => {
                    let (frontend, opt) = (msg.str(2), msg.map(3)?);
                    let (d, b2) = (d.clone(), b.clone());
                    aside(move || b2.run(&d, &frontend, &opt)).await?;
                    let image = Enc::new().msg(3, Enc::new().str(1, &b.id));
                    Ok(Enc::new().msg(3, image).0)
                }
                "Return" => {
                    let e = msg.msg(2)?;
                    b.end(match e.num(1) {
                        // empty when the client only wanted to see our `Ping`
                        0 => Ok(lock(&b.st).outcome.clone()),
                        code => fail(code as u32, e.str(2)),
                    });
                    Ok(vec![])
                }
                "Evaluate" | "Warn" | "Inputs" => Ok(vec![]),
                _ => fail(UNIMPLEMENTED, format!("winlinux has no {path}")),
            }
        }
        _ => fail(UNIMPLEMENTED, format!("winlinux has no {path}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dockerignore() {
        let t = "\u{feff}# no\n\n  *.log \n/a//b/\n!keep/./x\n! y\n#z\n./\n a/../c\n";
        let want = ["*.log", "a/b", "!keep/x", "!y", ".", "c"];
        assert_eq!(ignored(t), want);
        assert_eq!(escape("a b\u{fc}*"), "a%20b%C3%BC%2A");
    }
}
