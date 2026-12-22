//! `docker build` (the classic builder API: `DOCKER_BUILDKIT=0`) and `docker commit`.
//! A `RUN` step is an ordinary container whose writable layer becomes the image layer.
use crate::api::{Resp::*, *};
use crate::dockerfile::*;
use crate::http::*;
use crate::images::{self, find_image, rec_id};
use crate::state::*;
use engine_vfs::creds::{Auth, host_of, unbase64};
use engine_vfs::overlay::{Comps, split};
use engine_vfs::pack::{self, Perm, Unpacked};
use engine_vfs::registry::ImageRef;
use engine_vfs::store::{hex, sha256_bytes};
use engine_vfs::{Node, Overlay, Resolved, Store};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

type Res<T> = Result<T, String>;

const NO_BUILDKIT: &str = "needs BuildKit, which winlinux does not have";

fn sha(s: &str) -> String {
    hex(&sha256_bytes(s.as_bytes()))
}

fn text<E: ToString>(e: E) -> String {
    e.to_string()
}

// ------------------------------------------------------------ image under construction

/// An image being made: the state between two steps.
#[derive(Clone)]
struct Img {
    /// The whole OCI image config.
    cfg: Value,
    layers: Vec<String>,
    args: BTreeMap<String, String>,
    esc: char,
    cmd_set: bool,
}

impl Img {
    fn scratch(esc: char) -> Img {
        Img {
            cfg: json!({"architecture": "amd64", "os": "linux", "config": {}, "history": [],
                "rootfs": {"type": "layers", "diff_ids": []}}),
            layers: vec![],
            args: BTreeMap::new(),
            esc,
            cmd_set: false,
        }
    }

    fn of(rec: &Value, esc: char) -> Img {
        let mut i = Img::scratch(esc);
        i.cfg = rec["config"].clone();
        i.layers = strs(&rec["layers"]);
        if !i.cfg["config"].is_object() {
            i.cfg["config"] = json!({});
        }
        i
    }

    fn c(&mut self) -> &mut Map<String, Value> {
        self.cfg["config"]
            .as_object_mut()
            .expect("an object since of()")
    }

    fn env(&self) -> Vec<String> {
        strs(&self.cfg["config"]["Env"])
    }

    /// A variable: ENV wins over ARG.
    fn get(&self, k: &str) -> Option<String> {
        let env = self.env();
        let mut pairs = env.iter().filter_map(|e| e.split_once('='));
        let v = pairs.find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
        v.or_else(|| self.args.get(k).cloned())
    }

    fn words(&self, s: &str) -> Res<Vec<String>> {
        words(s, self.esc, true, &|k| self.get(k))
    }

    fn one(&self, s: &str) -> Res<String> {
        Ok(words(s, self.esc, false, &|k| self.get(k))?.concat())
    }

    /// Exec form as it is, shell form wrapped in the shell.
    fn argv(&self, s: &str) -> Vec<String> {
        json_args(s).unwrap_or_else(|| {
            let mut sh = strs(&self.cfg["config"]["Shell"]);
            if sh.is_empty() {
                sh = ["/bin/sh", "-c"].map(String::from).to_vec();
            }
            sh.push(s.to_string());
            sh
        })
    }

    /// `path` below the working directory unless absolute.
    fn abs(&self, path: &str) -> String {
        let wd = self.cfg["config"]["WorkingDir"].as_str().unwrap_or("");
        if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}/{path}", wd.trim_matches('/'))
        }
    }

    fn extend(&mut self, map: &str, items: impl IntoIterator<Item = (String, Value)>) {
        let mut m = self.cfg["config"][map]
            .as_object()
            .cloned()
            .unwrap_or_default();
        m.extend(items);
        self.c().insert(map.into(), Value::Object(m));
    }

    /// `KEY=value ...`, or the old `KEY value` form.
    fn pairs(&self, i: &Instr) -> Res<Vec<(String, String)>> {
        let first = i.rest.split_whitespace().next().unwrap_or("");
        if !first.contains('=') {
            let (k, v) = i
                .rest
                .split_once(char::is_whitespace)
                .ok_or_else(|| format!("{} must have two arguments", i.kw))?;
            return Ok(vec![(self.one(k)?, self.one(v.trim())?)]);
        }
        let pair = |w: &String| match w.split_once('=') {
            Some((k, v)) => Ok((k.to_string(), v.to_string())),
            None => Err(format!("Syntax error - can't find = in \"{w}\"")),
        };
        self.words(&i.rest)?.iter().map(pair).collect()
    }

    /// Instructions that change the config only; false if `i` is none of them.
    fn meta(&mut self, i: &Instr) -> Res<bool> {
        match i.kw.as_str() {
            "ENV" => {
                let mut env = self.env();
                for (k, v) in self.pairs(i)? {
                    let new = format!("{k}={v}");
                    match env.iter_mut().find(|e| e.split('=').next() == Some(&k)) {
                        Some(e) => *e = new,
                        None => env.push(new),
                    }
                }
                self.c().insert("Env".into(), json!(env));
            }
            "LABEL" => {
                let p = self.pairs(i)?;
                self.extend("Labels", p.into_iter().map(|(k, v)| (k, json!(v))));
            }
            "MAINTAINER" => self.cfg["author"] = json!(i.rest),
            "USER" => {
                let u = self.one(&i.rest)?;
                self.c().insert("User".into(), json!(u));
            }
            "STOPSIGNAL" => {
                let s = self.one(&i.rest)?;
                self.c().insert("StopSignal".into(), json!(s));
            }
            "SHELL" => {
                let s = json_args(&i.rest).ok_or("SHELL requires the arguments in JSON form")?;
                self.c().insert("Shell".into(), json!(s));
            }
            "CMD" => {
                let a = self.argv(&i.rest);
                self.c().insert("Cmd".into(), json!(a));
                self.cmd_set = true;
            }
            "ENTRYPOINT" => {
                let a = self.argv(&i.rest);
                self.c().insert("Entrypoint".into(), json!(a));
                if !self.cmd_set {
                    self.c().remove("Cmd"); // the base image's belongs to its entrypoint
                }
            }
            "EXPOSE" => {
                let mut ports = Vec::new();
                for w in self.words(&i.rest)? {
                    let (r, proto) = w.split_once('/').unwrap_or((&w, "tcp"));
                    let (a, b) = r.split_once('-').unwrap_or((r, r));
                    let bad = |_| format!("invalid containerPort: {w}");
                    let (a, b): (u16, u16) = (a.parse().map_err(bad)?, b.parse().map_err(bad)?);
                    let name = |p| format!("{p}/{}", proto.to_lowercase());
                    ports.extend((a..=b).map(|p| (name(p), json!({}))));
                }
                self.extend("ExposedPorts", ports);
            }
            "VOLUME" => {
                let v = match json_args(&i.rest) {
                    Some(v) => v,
                    None => self.words(&i.rest)?,
                };
                self.extend("Volumes", v.into_iter().map(|p| (p, json!({}))));
            }
            "ONBUILD" => {
                let mut v = strs(&self.cfg["config"]["OnBuild"]);
                v.push(i.rest.clone());
                self.c().insert("OnBuild".into(), json!(v));
            }
            "HEALTHCHECK" => {
                let h = healthcheck(i)?;
                self.c().insert("Healthcheck".into(), h);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Records a finished step in the image history.
    fn finish(&mut self, by: &str, created: &str, layer: Option<&str>) {
        let mut h = json!({"created": created, "created_by": by});
        match layer {
            Some(l) => {
                self.layers.push(l.to_string());
                let mut ids = strs(&self.cfg["rootfs"]["diff_ids"]);
                ids.push(l.to_string());
                self.cfg["rootfs"] = json!({"type": "layers", "diff_ids": ids});
            }
            None => h["empty_layer"] = json!(true),
        }
        self.cfg["created"] = json!(created);
        match self.cfg["history"].as_array_mut() {
            Some(a) => a.push(h),
            None => self.cfg["history"] = json!([h]),
        }
    }

    /// The image record, without a name. The id is the hash of the config, as in docker.
    fn record(&self) -> Value {
        let id = format!("sha256:{}", sha(&self.cfg.to_string()));
        json!({"manifest_digest": id, "config": self.cfg, "layers": self.layers})
    }

    fn open(&self, store: &Store) -> Res<Overlay> {
        pack::open_layers(store, &self.layers).map_err(text)
    }
}

fn healthcheck(i: &Instr) -> Res<Value> {
    let t = Instr::new(&i.rest);
    let mut h = match (t.kw.as_str(), json_args(&t.rest)) {
        ("NONE", _) => json!({"Test": ["NONE"]}),
        ("CMD", Some(a)) => json!({"Test": ([vec!["CMD".to_string()], a].concat())}),
        ("CMD", None) => json!({"Test": ["CMD-SHELL", t.rest]}),
        (k, _) => return Err(format!("Unknown type \"{k}\" in HEALTHCHECK (try CMD)")),
    };
    for (k, v) in &i.flags {
        let (key, n) = match k.as_str() {
            "interval" => ("Interval", duration(v)?),
            "timeout" => ("Timeout", duration(v)?),
            "start-period" => ("StartPeriod", duration(v)?),
            "start-interval" => ("StartInterval", duration(v)?),
            "retries" => ("Retries", v.parse().map_err(text)?),
            _ => return Err(format!("Unknown flag: {k}")),
        };
        h[key] = json!(n);
    }
    Ok(h)
}

// ------------------------------------------------------------ paths

/// The components of `path` without `.` and `..`.
fn clean(path: &str) -> Comps {
    let mut all: Comps = Vec::new();
    for c in split(path.as_bytes()) {
        match c.as_slice() {
            b"." => {}
            b".." => drop(all.pop()),
            _ => all.push(c),
        }
    }
    all
}

fn join(c: &[Vec<u8>]) -> String {
    format!("/{}", String::from_utf8_lossy(&c.join(&b'/')))
}

fn found(ov: &Overlay, path: &str) -> Option<Node> {
    let p = join(&clean(path));
    match ov.resolve(&[], p.as_bytes(), true, &|_| false) {
        Ok(Resolved::Found { node, .. }) => Some(node),
        _ => None,
    }
}

/// `path` with the image's symlinks followed, whether or not all of it exists.
fn real(ov: &Overlay, path: &str) -> Res<Comps> {
    let all = clean(path);
    for k in (0..=all.len()).rev() {
        let head = join(&all[..k]);
        let mut at = match ov.resolve(&[], head.as_bytes(), true, &|_| false) {
            Ok(Resolved::Found { comps, .. }) => comps,
            Ok(Resolved::Missing { parent, name, .. }) => [parent, vec![name]].concat(),
            _ => continue,
        };
        at.extend_from_slice(&all[k..]);
        return Ok(at);
    }
    Err(format!("cannot resolve {path}"))
}

/// The sources `pattern` names in `ov`: (base name, node). Wildcards stay within a name.
/// shortcut: `*` and `?` only; add `[a-z]` when a Dockerfile needs it.
fn sources(ov: &Overlay, pattern: &str) -> Res<Vec<(Vec<u8>, Node)>> {
    let mut at: Vec<Comps> = vec![vec![]];
    for seg in clean(pattern) {
        let pat = String::from_utf8_lossy(&seg).into_owned();
        if !pat.contains(['*', '?']) {
            at.iter_mut().for_each(|d| d.push(seg.clone()));
            continue;
        }
        let mut next = Vec::new();
        for dir in &at {
            let Some(n) = found(ov, &join(dir)).filter(|n| n.inode.is_dir()) else {
                continue;
            };
            let l = ov.readdir(&n).map_err(|e| format!("errno {e}"))?;
            let mut names: Vec<Vec<u8>> = l.into_iter().map(|(n, _)| n).collect();
            names.retain(|n| images::glob(&pat, &String::from_utf8_lossy(n)));
            names.sort();
            next.extend(names.into_iter().map(|n| [dir.clone(), vec![n]].concat()));
        }
        at = next;
    }
    let hit: Vec<_> = at
        .iter()
        .filter_map(|p| Some((p.last().cloned().unwrap_or_default(), found(ov, &join(p))?)))
        .collect();
    if hit.is_empty() {
        return Err(format!(
            "file not found in build context or excluded by .dockerignore: stat {pattern}: file does not exist"
        ));
    }
    Ok(hit)
}

/// `--chown=user[:group]`, names looked up in the image.
fn chown(ov: &Overlay, spec: &str) -> Res<(u32, u32)> {
    let id = |s: &str, file: &str| -> Res<u32> {
        if let Ok(n) = s.parse() {
            return Ok(n);
        }
        let data = found(ov, file).and_then(|n| ov.data_path(&n));
        let text = data.and_then(|p| fs::read(p).ok()).unwrap_or_default();
        let text = String::from_utf8_lossy(&text);
        let line = text.lines().find(|l| l.split(':').next() == Some(s));
        line.and_then(|l| l.split(':').nth(2)?.parse().ok())
            .ok_or_else(|| format!("unable to find {s} in {file}"))
    };
    match spec.split_once(':') {
        Some((u, g)) => Ok((id(u, "/etc/passwd")?, id(g, "/etc/group")?)),
        // without a group: the same number, as docker documents it
        None => id(spec, "/etc/passwd").map(|u| (u, u)),
    }
}

/// Whether `ADD` unpacks the file.
/// shortcut: bzip2 and xz archives are refused, no decoder for them in the project.
fn is_archive(p: &Path) -> Res<bool> {
    let read = || -> io::Result<Vec<u8>> {
        let mut head = Vec::new();
        fs::File::open(p)?.take(512).read_to_end(&mut head)?;
        if head.starts_with(&[0x1f, 0x8b]) || head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            head.clear();
            // a file that only looks compressed is copied as it is
            let r = engine_vfs::registry::decompress(fs::File::open(p)?);
            let _ = r.and_then(|r| r.take(512).read_to_end(&mut head));
        }
        Ok(head)
    };
    let head = read().map_err(text)?;
    if head.starts_with(b"BZh") || head.starts_with(b"\xfd7zXZ\0") {
        return Err("bzip2 and xz archives are not supported, use gzip or zstd".into());
    }
    Ok(head.get(257..262) == Some(b"ustar"))
}

/// A `COPY` or `ADD` with its paths worked out.
struct Copy {
    /// `--from`; None is the build context.
    src: Option<Overlay>,
    target: Overlay,
    perm: Perm,
    items: Vec<(Node, Comps)>,
    /// `ADD x.tar`: the file, its node, where to unpack it.
    archives: Vec<(PathBuf, Node, Comps)>,
}

impl Copy {
    /// What the result depends on besides the image it goes into.
    fn hash(&self, ctx: &Unpacked) -> io::Result<String> {
        let ov = self.src.as_ref().unwrap_or(ctx.overlay());
        let nodes = self.items.iter().map(|(n, _)| n);
        nodes
            .chain(self.archives.iter().map(|(_, n, _)| n))
            .map(|n| pack::tree_hash(ov, n))
            .collect()
    }

    fn layer(&self, store: &Store, ctx: &Unpacked) -> io::Result<String> {
        let ov = self.src.as_ref().unwrap_or(ctx.overlay());
        let mut tars = Vec::new();
        for (p, _, to) in &self.archives {
            tars.push((Unpacked::new(store, fs::File::open(p)?)?, to));
        }
        let mut items: Vec<_> = self
            .items
            .iter()
            .map(|(n, to)| (ov, n.clone(), to.clone()))
            .collect();
        for (u, to) in &tars {
            let root = u
                .overlay()
                .root()
                .map_err(|e| io::Error::other(format!("errno {e}")))?;
            items.push((u.overlay(), root, (*to).clone()));
        }
        pack::copy_layer(store, &self.target, &[], &items, self.perm)
    }
}

// ------------------------------------------------------------ builder

struct Builder<'a> {
    d: &'a Arc<Daemon>,
    conn: &'a mut Conn,
    quiet: bool,
    cache: bool,
    /// Cleared by the first step of a stage that is not in the cache.
    hits: bool,
    ctx: Unpacked,
    build_args: BTreeMap<String, String>,
    network: String,
    /// Finished stages: name and image.
    stages: Vec<(String, Img)>,
    /// By-id records that keep the layers made so far; removed at the end.
    pins: Vec<String>,
    /// `X-Registry-Config`: registry -> credentials.
    auths: Value,
}

impl Builder<'_> {
    fn say(&mut self, s: &str) -> Res<()> {
        if self.quiet {
            return Ok(());
        }
        writeln!(self.conn, "{}", json!({"stream": s})).map_err(|e| format!("client gone: {e}"))
    }

    /// Keeps `rec` until the build ends; returns the name it can be run under. The name is
    /// this build's own, so that builds at the same time do not remove each other's.
    fn pin(&mut self, rec: &Value) -> Res<String> {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let (pin, pid) = (engine_vfs::PIN, std::process::id());
        let mut r = rec.clone();
        let name = format!("{pin}{}.{pid}.{n}", rec_id(rec));
        r["name"] = json!(name);
        engine_vfs::put_image(&self.d.store, &r).map_err(text)?;
        self.pins.push(name.clone());
        Ok(name)
    }

    fn base(&mut self, name: &str, pull: bool, esc: char) -> Res<Img> {
        if name == "scratch" {
            return Ok(Img::scratch(esc));
        }
        let mut stages = self.stages.iter().rev();
        if let Some((_, i)) = stages.find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            return Ok(Img {
                args: BTreeMap::new(),
                cmd_set: false,
                ..i.clone()
            });
        }
        if let Some(r) = find_image(self.d, name).filter(|_| !pull) {
            return Ok(Img::of(&r, esc));
        }
        self.say(&format!("Pulling {name}\n"))?;
        let auth = |registry: &str| {
            let mut all = self.auths.as_object().into_iter().flatten();
            let mine = all.find(|(k, _)| host_of(k) == host_of(registry));
            mine.map_or(Auth::Anonymous, |(_, v)| Auth::from_json(v))
        };
        let r = engine_vfs::registry::pull(&self.d.store, name, auth, &mut |_| {}).map_err(text)?;
        Ok(Img::of(&r, esc))
    }

    /// Runs the Dockerfile `src`; returns the final image.
    fn run(&mut self, src: &str, target: &str, pull: bool, labels: &Value) -> Res<Value> {
        let (instrs, esc) = parse(src);
        let mut globals: BTreeMap<String, String> = [
            ("TARGETPLATFORM", "linux/amd64"),
            ("BUILDPLATFORM", "linux/amd64"),
            ("TARGETOS", "linux"),
            ("BUILDOS", "linux"),
            ("TARGETARCH", "amd64"),
            ("BUILDARCH", "amd64"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
        let total = instrs.len();
        let steps = instrs.into_iter().enumerate();
        let mut todo: VecDeque<_> = steps.map(|(n, i)| (Some(n + 1), i)).collect();
        let mut cur: Option<(String, Img)> = None;
        let mut key = String::new();
        while let Some((n, i)) = todo.pop_front() {
            if i.kw == "FROM"
                && let Some(done) = cur.take()
            {
                self.stages.push(done);
                if self.target(target).is_some() {
                    break;
                }
            }
            self.say(&match n {
                Some(n) => format!("Step {n}/{total} : {}\n", i.text()),
                None => format!("# Executing ONBUILD trigger\n{}\n", i.text()),
            })?;
            if i.kw == "FROM" {
                let w = words(&i.rest, esc, true, &|k| globals.get(k).cloned())?;
                let name = match w.as_slice() {
                    [_] => self.stages.len().to_string(),
                    [_, a, n] if a.eq_ignore_ascii_case("as") => n.clone(),
                    _ => return Err("FROM requires either one or three arguments".into()),
                };
                let mut img = self.base(&w[0], pull, esc)?;
                for t in strs(&img.cfg["config"]["OnBuild"]).iter().rev() {
                    todo.push_front((None, Instr::new(t)));
                }
                img.c().remove("OnBuild");
                key = sha(&format!("{}{:?}", img.cfg, img.layers));
                self.hits = self.cache;
                self.pin(&img.record())?;
                cur = Some((name, img));
                continue;
            }
            if i.kw == "ARG" {
                let known = cur.as_ref().map(|c| c.1.clone());
                let get = |k: &str| match &known {
                    Some(img) => img.get(k),
                    None => globals.get(k).cloned(),
                };
                for w in words(&i.rest, esc, true, &get)? {
                    let (k, default) = match w.split_once('=') {
                        Some((k, v)) => (k, Some(v.to_string())),
                        None => (w.as_str(), None),
                    };
                    let v = self.build_args.get(k).cloned().or(default);
                    let Some(v) = v.or_else(|| globals.get(k).cloned()) else {
                        continue;
                    };
                    match &mut cur {
                        Some((_, img)) => img.args.insert(k.to_string(), v),
                        None => globals.insert(k.to_string(), v),
                    };
                }
                continue;
            }
            let Some((_, img)) = &mut cur else {
                return Err("no build stage in current context".into());
            };
            key = self.step(img, &i, &key)?;
            let rec = img.record();
            self.pin(&rec)?;
            self.say(&format!(" ---> {}\n", &rec_id(&rec)[7..19]))?;
        }
        self.stages.extend(cur);
        let last = match target {
            "" => self.stages.last().map(|s| &s.1),
            t => self.target(t),
        };
        let mut img = last
            .ok_or_else(|| format!("failed to reach build target {target} in Dockerfile"))?
            .clone();
        if let Some(l) = labels.as_object().filter(|l| !l.is_empty()) {
            img.extend("Labels", l.clone());
        }
        Ok(img.record())
    }

    /// The finished stage with the name or number `t`.
    fn target(&self, t: &str) -> Option<&Img> {
        let by_name = |(n, _): &&(String, Img)| n.eq_ignore_ascii_case(t);
        let named = self.stages.iter().find(by_name);
        named
            .or_else(|| self.stages.get(t.parse::<usize>().ok()?))
            .map(|s| &s.1)
    }

    /// One instruction that makes an image; returns the cache key of the result.
    fn step(&mut self, img: &mut Img, i: &Instr, parent: &str) -> Res<String> {
        let store = self.d.store.clone();
        let copies = matches!(i.kw.as_str(), "COPY" | "ADD");
        if i.rest.starts_with("<<") || copies && i.rest.contains(" <<") {
            return Err(format!("a here-document {NO_BUILDKIT}"));
        }
        let mut next = img.clone();
        let is_meta = next.meta(i)?;
        let mut dep = format!("{parent}\0{}\0{:?}", i.text(), img.args);
        let mut copy = None;
        let mut wd = String::new();
        match i.kw.as_str() {
            _ if is_meta => {}
            "RUN" => {}
            "COPY" | "ADD" => {
                let c = self.plan_copy(img, i)?;
                dep += &c.hash(&self.ctx).map_err(text)?;
                copy = Some(c);
            }
            "WORKDIR" => {
                wd = join(&clean(&img.abs(&img.one(&i.rest)?)));
                next.c().insert("WorkingDir".into(), json!(wd));
            }
            k => return Err(format!("unknown instruction: {k}")),
        }
        let key = sha(&dep);
        let file = store.root.join("buildcache").join(&key);
        let read = || serde_json::from_slice::<Value>(&fs::read(&file).ok()?).ok();
        let there = |v: &Value| match v["layer"].as_str() {
            Some(l) => store.layer_db_path(&l[7..]).exists(),
            None => true,
        };
        let done = match self.hits.then(read).flatten().filter(there) {
            Some(v) => {
                self.say(" ---> Using cache\n")?;
                v
            }
            None => {
                self.hits = false; // like docker: the rest of the stage is made anew
                let failed = |e: io::Error| format!("{} failed: {e}", i.kw);
                let layer = if let Some(c) = &copy {
                    Some(c.layer(&store, &self.ctx).map_err(failed)?)
                } else if i.kw == "RUN" {
                    Some(self.run_step(img, i)?)
                } else if !wd.is_empty() {
                    let ov = img.open(&store)?;
                    let at = [real(&ov, &wd)?];
                    let make = found(&ov, &wd).is_none();
                    let make =
                        make.then(|| pack::copy_layer(&store, &ov, &at, &[], Perm::default()));
                    make.transpose().map_err(failed)?
                } else {
                    None
                };
                let v = json!({"created": now(), "layer": layer});
                let _ = fs::create_dir_all(store.root.join("buildcache"));
                fs::write(&file, v.to_string()).map_err(text)?;
                v
            }
        };
        let by = match i.kw.as_str() {
            "RUN" => img.argv(&i.rest).join(" "),
            _ => format!("/bin/sh -c #(nop) {}", i.text()),
        };
        let created = done["created"].as_str().unwrap_or("");
        next.finish(&by, created, done["layer"].as_str());
        *img = next;
        Ok(key)
    }

    fn run_step(&mut self, img: &Img, i: &Instr) -> Res<String> {
        let mut net = self.network.clone();
        for (k, v) in &i.flags {
            match k.as_str() {
                "network" => net = v.clone(),
                // such a mount only saves work; its files end up in the layer here
                "mount" if v.contains("type=cache") || v.contains("type=tmpfs") => {}
                _ => return Err(format!("RUN --{k}={v} {NO_BUILDKIT}")),
            }
        }
        let rec = img.record();
        let name = self.pin(&rec)?;
        let argv = img.argv(&i.rest);
        let args = img.args.iter().map(|(k, v)| format!("{k}={v}"));
        let c = &img.cfg["config"];
        let cfg = json!({"Image": name, "_ImageName": name, "Entrypoint": [], "Cmd": argv,
            "Env": args.chain(img.env()).collect::<Vec<_>>(), "WorkingDir": c["WorkingDir"],
            "User": c["User"], "Labels": {}, "HostConfig": {"NetworkMode": net}});
        let c = self
            .d
            .create(None, &name, rec_id(&rec), cfg)
            .map_err(|e| e.1)?;
        let r = self.run_container(&c, &argv);
        if r.is_err() && c.signal(9).is_ok() {
            c.wait_stopped(Duration::from_secs(30)); // the client went away
        }
        self.d.remove(&c);
        r
    }

    fn run_container(&mut self, c: &Arc<Container>, argv: &[String]) -> Res<String> {
        self.say(&format!(" ---> Running in {}\n", c.cid()))?;
        self.d.join_create_networks(c).map_err(|e| e.1)?;
        let (_, rx) = c.subscribe(false, true);
        c.start(self.d)?;
        c.close_stdin();
        for (_, data, _) in rx.into_iter().flatten() {
            self.say(&String::from_utf8_lossy(&data))?;
        }
        let code = c.wait("");
        if code != 0 {
            let cmd = argv.join(" ");
            return Err(format!(
                "The command '{cmd}' returned a non-zero code: {code}"
            ));
        }
        pack::commit_container(&self.d.store, c.cid()).map_err(text)
    }

    fn plan_copy(&mut self, img: &Img, i: &Instr) -> Res<Copy> {
        let store = self.d.store.clone();
        let target = img.open(&store)?;
        let mut perm = Perm::default();
        let mut src = None;
        for (k, v) in &i.flags {
            let v = img.one(v)?;
            match k.as_str() {
                "from" => {
                    let nth = v.parse::<usize>().ok().and_then(|n| self.stages.get(n));
                    let of = match nth {
                        Some((_, i)) => i.clone(),
                        None => self.base(&v, false, img.esc)?,
                    };
                    src = Some(of.open(&store)?);
                }
                "chown" => (perm.uid, perm.gid) = chown(&target, &v)?,
                "chmod" => {
                    let m = u32::from_str_radix(&v, 8).ok().filter(|m| *m <= 0o7777);
                    perm.mode = Some(m.ok_or(format!("invalid --chmod={v}, it must be octal"))?);
                }
                "link" => {}
                _ => return Err(format!("Unknown flag: {k}")),
            }
        }
        let w = match json_args(&i.rest) {
            Some(w) => w.iter().map(|w| img.one(w)).collect::<Res<Vec<_>>>()?,
            None => img.words(&i.rest)?,
        };
        let Some((dest, pats)) = w.split_last().filter(|(_, p)| !p.is_empty()) else {
            return Err(format!("{} requires at least two arguments", i.kw));
        };
        let from = src.as_ref().unwrap_or(self.ctx.overlay());
        let mut hits = Vec::new();
        for p in pats {
            if p.contains("://") {
                return Err(format!("{} from a URL is not supported: {p}", i.kw));
            }
            hits.extend(sources(from, p)?);
        }
        let slash = dest.ends_with('/') || dest.ends_with("/.") || dest == ".";
        if hits.len() > 1 && !slash {
            return Err(format!(
                "When using {} with more than one source file, the destination must be a directory and end with a /",
                i.kw
            ));
        }
        let dest = img.abs(dest);
        let into = slash || found(&target, &dest).is_some_and(|n| n.inode.is_dir());
        let at = real(&target, &dest)?;
        let (mut items, mut archives) = (Vec::new(), Vec::new());
        for (name, n) in hits {
            let file = from.data_path(&n).filter(|_| n.inode.is_reg());
            let unpack = i.kw == "ADD" && src.is_none();
            if let Some(p) = file.filter(|_| unpack)
                && is_archive(&p)?
            {
                archives.push((p, n, at.clone()));
                continue;
            }
            let mut to = at.clone();
            if into && !n.inode.is_dir() {
                to.push(name); // of a directory the contents are copied
            }
            items.push((n, to));
        }
        Ok(Copy {
            src,
            target,
            perm,
            items,
            archives,
        })
    }
}

impl Drop for Builder<'_> {
    /// Removes the pins, but not their layers: those are the build cache.
    fn drop(&mut self) {
        for p in &self.pins {
            let _ = fs::remove_file(self.d.store.image_record_path(p));
        }
    }
}

/// Names the image; returns the names.
fn tag_all(d: &Daemon, rec: &Value, names: &[&str]) -> Res<Vec<String>> {
    let mut out = Vec::new();
    for t in names.iter().filter(|t| !t.is_empty()) {
        let n = engine_vfs::tag_image(&d.store, rec, t).map_err(text)?;
        d.event("image", "tag", rec_id(rec), json!({"name": n}));
        out.push(n);
    }
    if out.is_empty() {
        engine_vfs::pin_image(&d.store, rec).map_err(text)?;
    }
    Ok(out)
}

pub fn build(d: &Arc<Daemon>, req: &mut Req, conn: &mut Conn) -> io::Result<Resp> {
    let q = |k: &str| req.query.get(k).map_or("", |s| s.as_str());
    if !q("remote").is_empty() {
        return err(400, "building from a remote context is not supported");
    }
    let obj = |k: &str| serde_json::from_str::<Value>(q(k)).unwrap_or(Value::Null);
    let Some(tar) = &req.spool else {
        return err(400, "no build context");
    };
    let ctx = match Unpacked::new(&d.store, tar.open()?) {
        Ok(c) => c,
        Err(e) => return err(400, format!("cannot read the build context: {e}")),
    };
    let file = match q("dockerfile") {
        "" => "Dockerfile",
        f => f,
    };
    let node = found(ctx.overlay(), file).filter(|n| n.inode.is_reg());
    let Some(node) = node else {
        return err(500, format!("Cannot locate specified Dockerfile: {file}"));
    };
    let src = match ctx.overlay().data_path(&node) {
        Some(p) => String::from_utf8_lossy(&fs::read(p)?).into_owned(),
        None => String::new(),
    };
    if parse(&src).0.is_empty() {
        return err(400, format!("the Dockerfile ({file}) cannot be empty"));
    }
    stream_head(conn.as_mut(), 200, "application/json")?;
    let args = obj("buildargs");
    let args = args.as_object().into_iter().flatten();
    let cache = !req.flag("nocache");
    let mut b = Builder {
        d,
        conn,
        quiet: req.flag("q"),
        cache,
        hits: cache,
        ctx,
        build_args: args
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .collect(),
        network: q("networkmode").to_string(),
        stages: vec![],
        pins: vec![],
        auths: req
            .headers
            .get("x-registry-config")
            .and_then(|h| serde_json::from_slice(&unbase64(h)?).ok())
            .unwrap_or_default(),
    };
    let mut r = b.run(&src, q("target"), req.flag("pull"), &obj("labels"));
    let mut names = Vec::new();
    if let Ok(rec) = &r {
        match tag_all(d, rec, &req.all("t")) {
            Ok(n) => names = n,
            Err(e) => r = Err(e),
        }
    }
    let quiet = b.quiet;
    drop(b);
    match r {
        Ok(rec) => {
            let id = rec_id(&rec);
            writeln!(conn, "{}", json!({"aux": {"ID": id}}))?;
            let mut out = vec![format!("{id}\n")];
            if !quiet {
                out = vec![format!("Successfully built {}\n", &id[7..19])];
                let tagged = names.iter().map(|n| format!("Successfully tagged {n}\n"));
                out.extend(tagged);
            }
            for l in out {
                writeln!(conn, "{}", json!({"stream": l}))?;
            }
        }
        Err(e) => writeln!(
            conn,
            "{}",
            json!({"errorDetail": {"message": e}, "error": e})
        )?,
    }
    Ok(Done)
}

/// Forgets the build cache and deletes its layers that no image has.
pub fn prune(d: &Daemon) -> io::Result<Resp> {
    let recs = engine_vfs::image_records(&d.store)?;
    let used: Vec<String> = recs.iter().flat_map(|r| strs(&r["layers"])).collect();
    let mut gone = Vec::new();
    let dir = fs::read_dir(d.store.root.join("buildcache"));
    for e in dir.into_iter().flatten().flatten() {
        let v: Value = serde_json::from_slice(&fs::read(e.path())?).unwrap_or_default();
        fs::remove_file(e.path())?;
        gone.push(e.file_name().to_string_lossy().into_owned());
        if let Some(l) = v["layer"].as_str().filter(|l| !used.iter().any(|u| u == l)) {
            let _ = fs::remove_file(d.store.layer_db_path(&l[7..]));
        }
    }
    Ok(Json(
        200,
        json!({"CachesDeleted": gone, "SpaceReclaimed": crate::images::reclaim(d)?}),
    ))
}

/// `docker commit`
pub fn commit(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let q = |k: &str| req.query.get(k).map_or("", |s| s.as_str());
    let Ok(c) = d.find(q("container")) else {
        return err(404, format!("No such container: {}", q("container")));
    };
    let Some(base) = find_image(d, &c.image_id) else {
        return err(404, format!("No such image: {}", c.image_id));
    };
    let mut img = Img::of(&base, '\\');
    const KEYS: [&str; 10] = [
        "Env",
        "Cmd",
        "Entrypoint",
        "WorkingDir",
        "User",
        "Labels",
        "ExposedPorts",
        "Volumes",
        "Healthcheck",
        "StopSignal",
    ];
    for k in KEYS {
        if !c.cfg[k].is_null() {
            img.c().insert(k.into(), c.cfg[k].clone());
        }
    }
    for change in req.all("changes").iter().flat_map(|c| c.lines()) {
        match img.meta(&Instr::new(change)) {
            Ok(true) => {}
            Ok(false) => return err(400, format!("invalid change: {change}")),
            Err(e) => return err(400, e),
        }
    }
    let layer = pack::commit_container(&d.store, c.cid())?;
    if !q("author").is_empty() {
        img.cfg["author"] = json!(q("author"));
    }
    img.finish(&strs(&c.cfg["Cmd"]).join(" "), &now(), Some(&layer));
    let rec = img.record();
    let name = match (q("repo"), q("tag")) {
        ("", _) => String::new(),
        (r, "") => r.to_string(),
        (r, t) => format!("{r}:{t}"),
    };
    // the CLI sends "docker.io/library/x"
    let name = Some(name).filter(|n| !n.is_empty());
    let name = name.map_or(String::new(), |n| ImageRef::parse(&n).name());
    if let Err(e) = tag_all(d, &rec, &[&name]) {
        return err(500, e);
    }
    d.cevent(&c, "commit", json!({"imageID": rec_id(&rec)}));
    Ok(Json(201, json!({"Id": rec_id(&rec)})))
}
