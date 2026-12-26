//! `docker build` and `docker commit`. The classic builder API (`DOCKER_BUILDKIT=0`) is here,
//! BuildKit's is in `buildkit.rs`; both use `make`.
//! A `RUN` step is an ordinary container whose writable layer becomes the image layer.
use crate::api::{Resp::*, *};
use crate::dockerfile::*;
use crate::http::*;
use crate::images::{self, find_image, rec_id};
use crate::state::*;
use engine_vfs::creds::{Auth, host_of, unbase64};
use engine_vfs::overlay::{Comps, split};
use engine_vfs::pack::{self, Cleanup, Perm, Unpacked};
use engine_vfs::registry::{self, ImageRef};
use engine_vfs::store::{copy_hashing, hex, sha256_bytes};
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

/// The image architecture of a `--platform` value.
pub fn arch(platform: &str) -> Res<&'static str> {
    let arm = registry::on_platform("x", Some(platform))?.ends_with("#arm64");
    Ok(if arm { "arm64" } else { "amd64" })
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
        json_args(s).unwrap_or_else(|| self.shell(s.to_string()))
    }

    fn shell(&self, line: String) -> Vec<String> {
        let mut sh = strs(&self.cfg["config"]["Shell"]);
        if sh.is_empty() {
            sh = ["/bin/sh", "-c"].map(String::from).to_vec();
        }
        sh.push(line);
        sh
    }

    /// The command of a RUN.
    fn command(&self, i: &Instr) -> Vec<String> {
        // `RUN <<EOF` and nothing else: the text is the script
        if let [d] = &i.docs[..]
            && is_doc(&i.rest)
            && !i.rest.trim_end().contains(char::is_whitespace)
        {
            let t = d.text();
            // shortcut: with `#!` the interpreter reads the script from its stdin
            return self.shell(
                match t.strip_prefix("#!").and_then(|t| t.split_once('\n')) {
                    Some((sh, _)) => format!("{} /dev/stdin <<'{1}'\n{t}{1}\n", sh.trim(), d.name),
                    None => t,
                },
            );
        }
        if i.docs.is_empty() {
            return self.argv(&i.rest);
        }
        let docs = i.docs.iter().map(|d| format!("{}{}\n", d.raw, d.name));
        self.shell(format!("{}\n{}", i.rest, docs.collect::<String>()))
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
fn sources(ov: &Overlay, pattern: &str) -> Res<Vec<(Vec<u8>, Node)>> {
    let mut at: Vec<Comps> = vec![vec![]];
    for seg in clean(pattern) {
        let pat = String::from_utf8_lossy(&seg).into_owned();
        if !pat.contains(['*', '?', '[']) {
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
        let data = found(ov, file).and_then(|n| ov.read_data(&n).ok());
        let text = data.unwrap_or_default();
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

/// What `COPY` takes of a directory.
#[derive(Clone, Default)]
struct Pick {
    /// Where the directory is, seen from where the patterns count.
    base: Comps,
    /// `--parents`: only what this pattern names, with the directories above it.
    only: Option<String>,
    /// `--exclude`, in their order; true for `!pattern`.
    not: Vec<(bool, String)>,
}

impl Pick {
    fn exclude(&mut self, p: &str) -> Res<()> {
        let (back, p) = match p.trim().strip_prefix('!') {
            Some(p) => (true, p.trim()),
            None => (false, p.trim()),
        };
        if p.is_empty() && !back {
            return Ok(());
        }
        if p.is_empty() || p.rfind('[') > p.rfind(']') {
            return Err(format!("invalid excludepatterns: [{p}]: syntax error"));
        }
        // with a slash in front it matches nothing, as in BuildKit
        let all = join(&clean(p));
        let p = all[!p.starts_with('/') as usize..].to_string();
        self.not.push((back, p));
        Ok(())
    }

    /// A pattern also counts for all that is below what it names.
    fn keeps(&self, at: &[Vec<u8>]) -> bool {
        let at = [&self.base[..], at].concat();
        let hit = |p: &String| (1..=at.len()).any(|k| images::path_glob(p, &join(&at[..k])[1..]));
        let last = self.not.iter().rfind(|(_, p)| hit(p));
        self.only.as_ref().is_none_or(hit) && last.is_none_or(|(back, _)| *back)
    }

    /// `--parents`: the entries of the directory that `path` counts from which lead to it.
    fn parents(&self, ov: &Overlay, path: &str) -> Res<Vec<(Node, Vec<u8>, Pick)>> {
        let (from, path) = path.split_once("/./").unwrap_or(("", path));
        let missing = || format!("{path}: not found");
        let errno = |e| format!("{path}: errno {e}");
        let top = found(ov, from).ok_or_else(missing)?;
        let want = clean(path);
        let mut p = self.clone();
        // only a wildcard may name nothing
        if !path.contains(['*', '?', '[']) {
            let there = ov.walk(&[real(ov, from)?, want.clone()].concat());
            if want.is_empty() || there.is_err() || !p.keeps(&want) {
                return Err(missing());
            }
        }
        p.only = Some(join(&want)[1..].to_string());
        let mut out = Vec::new();
        for (name, n) in ov.readdir(&top).map_err(errno)? {
            p.base = vec![name.clone()];
            if pack::wanted(ov, &n, &|at| p.keeps(at)).map_err(text)? {
                out.push((n, name, p.clone()));
            }
        }
        Ok(out)
    }
}

/// A `COPY` or `ADD` with its paths worked out.
struct Copy {
    /// `--from`; None is the build context.
    src: Option<Overlay>,
    target: Overlay,
    perm: Perm,
    items: Vec<(Node, Comps, Pick)>,
    /// `ADD x.tar`: the file, its node, where to unpack it.
    archives: Vec<(PathBuf, Node, Comps)>,
    /// Files from here-documents and URLs: their tree, and as in `items`.
    made: Option<(Unpacked, Vec<(Node, Comps)>)>,
}

/// The mounts of a RUN (`--mount`).
#[derive(Default)]
struct Mounts {
    /// type=bind: a layer below the container's own, so that it is not in the result.
    /// shortcut: writes into it are kept, BuildKit discards them.
    binds: Vec<Copy>,
    /// type=cache: (volume, directory, owner and mode for a new one).
    caches: Vec<(String, Comps, Perm)>,
    /// type=tmpfs: path and options.
    tmpfs: Map<String, Value>,
    /// type=secret: files on the host that go with the step, and where the container sees them.
    /// shortcut: the empty file they are mounted on stays in the layer.
    secrets: Vec<(Cleanup, String)>,
    /// type=secret,env=NAME
    env: Vec<String>,
}

impl Copy {
    /// What the result depends on besides the image it goes into.
    fn hash(&self, ctx: &Unpacked) -> io::Result<String> {
        let ov = self.src.as_ref().unwrap_or(ctx.overlay());
        let all = |ov, n| pack::tree_hash(ov, n, &|_| true);
        // where to: a wildcard may find the same contents under another name
        let item = |(n, to, p): &(Node, Comps, Pick)| {
            Ok(join(to) + "\0" + &pack::tree_hash(ov, n, &|at| p.keeps(at))?)
        };
        (self.items.iter().map(item))
            .chain(self.archives.iter().map(|(_, n, _)| all(ov, n)))
            .chain(
                self.made
                    .iter()
                    .flat_map(|(u, l)| l.iter().map(|(n, _)| all(u.overlay(), n))),
            )
            .collect()
    }

    fn layer(&self, store: &Store, ctx: &Unpacked) -> io::Result<String> {
        let ov = self.src.as_ref().unwrap_or(ctx.overlay());
        let mut tars = Vec::new();
        for (p, _, to) in &self.archives {
            tars.push((Unpacked::new(store, fs::File::open(p)?)?, to));
        }
        let all: &pack::Keep = &|_| true;
        let picks: Vec<_> = (self.items.iter())
            .map(|(_, _, p)| move |at: &[Vec<u8>]| p.keeps(at))
            .collect();
        let mut items: Vec<_> = (self.items.iter().zip(&picks))
            .map(|((n, to, _), p)| (ov, n.clone(), to.clone(), p as &pack::Keep))
            .collect();
        if let Some((u, l)) = &self.made {
            items.extend((l.iter()).map(|(n, to)| (u.overlay(), n.clone(), to.clone(), all)));
        }
        for (u, to) in &tars {
            let root = u
                .overlay()
                .root()
                .map_err(|e| io::Error::other(format!("errno {e}")))?;
            items.push((u.overlay(), root, (*to).clone(), all));
        }
        pack::copy_layer(store, &self.target, &[], &items, self.perm)
    }
}

// ------------------------------------------------------------ builder

/// What a build reports.
pub enum Say<'a> {
    /// The number of the instruction (none for an ONBUILD trigger), of how many, its text.
    Step(Option<usize>, usize, &'a str),
    Cached,
    /// The container of a RUN step.
    Running(&'a str),
    /// The image after a step.
    Made(&'a str),
    Log(&'a [u8]),
    /// Nothing new; an error says that the client is gone.
    Idle,
}

/// What to build.
pub struct Job<'a> {
    pub ctx: Unpacked,
    /// The Dockerfile.
    pub src: &'a str,
    pub target: &'a str,
    pub cache: bool,
    pub pull: bool,
    pub args: BTreeMap<String, String>,
    pub labels: Value,
    pub network: &'a str,
    /// `--platform`; "" is the host's.
    pub platform: &'a str,
    /// `--add-host`: NAME:ADDRESS
    pub hosts: Vec<String>,
    pub tags: &'a [&'a str],
    /// Credentials for a registry.
    pub auth: &'a dyn Fn(&str) -> Auth,
    /// The secret with this id.
    pub secret: &'a dyn Fn(&str) -> Option<Vec<u8>>,
}

/// Builds and tags; returns the image and its new names.
pub fn make(
    d: &Arc<Daemon>,
    job: Job,
    out: &mut dyn FnMut(Say) -> Res<()>,
) -> Res<(Value, Vec<String>)> {
    let mut b = Builder {
        d,
        out,
        cache: job.cache,
        hits: job.cache,
        ctx: job.ctx,
        build_args: job.args,
        platform: job.platform.to_string(),
        network: job.network.to_string(),
        hosts: job.hosts,
        stages: vec![],
        pins: vec![],
        auth: job.auth,
        secret: job.secret,
    };
    let rec = b.run(job.src, job.target, job.pull, &job.labels)?;
    let names = tag_all(d, &rec, job.tags)?;
    Ok((rec, names))
}

/// The regular file `path` of a build context.
pub fn text_file(ctx: &Unpacked, path: &str) -> io::Result<Option<String>> {
    let node = found(ctx.overlay(), path).filter(|n| n.inode.is_reg());
    let Some(node) = node else { return Ok(None) };
    let data = ctx.overlay().read_data(&node);
    let data = data.map_err(|e| io::Error::other(format!("errno {e}")))?;
    Ok(Some(String::from_utf8_lossy(&data).into_owned()))
}

struct Builder<'a> {
    d: &'a Arc<Daemon>,
    out: &'a mut dyn FnMut(Say) -> Res<()>,
    cache: bool,
    /// Cleared by the first step of a stage that is not in the cache.
    hits: bool,
    ctx: Unpacked,
    build_args: BTreeMap<String, String>,
    /// `--platform`; "" is the host's.
    platform: String,
    network: String,
    hosts: Vec<String>,
    /// Finished stages: name and image.
    stages: Vec<(String, Img)>,
    /// By-id records that keep the layers made so far; removed at the end.
    pins: Vec<String>,
    auth: &'a dyn Fn(&str) -> Auth,
    secret: &'a dyn Fn(&str) -> Option<Vec<u8>>,
}

impl Builder<'_> {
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

    fn base(&mut self, name: &str, pull: bool, esc: char, platform: &str) -> Res<Img> {
        let arch = arch(platform)?;
        if name == "scratch" {
            let mut img = Img::scratch(esc);
            img.cfg["architecture"] = json!(arch);
            return Ok(img);
        }
        let mut stages = self.stages.iter().rev();
        if let Some((_, i)) = stages.find(|(n, _)| n.eq_ignore_ascii_case(name)) {
            return Ok(Img {
                args: BTreeMap::new(),
                cmd_set: false,
                ..i.clone()
            });
        }
        // the name the image of this platform is stored under
        let full = registry::on_platform(name, Some(platform))?;
        if let Some(r) = find_image(self.d, &full).filter(|_| !pull) {
            return Ok(Img::of(&r, esc));
        }
        (self.out)(Say::Log(format!("Pulling {name}\n").as_bytes()))?;
        let r = registry::pull(&self.d.store, &full, self.auth, &mut |_| {}).map_err(text)?;
        Ok(Img::of(&r, esc))
    }

    /// Runs the Dockerfile `src`; returns the final image.
    fn run(&mut self, src: &str, target: &str, pull: bool, labels: &Value) -> Res<Value> {
        let (instrs, esc) = parse(src).map_err(|e| format!("dockerfile parse error: {e}"))?;
        let arch = arch(&self.platform)?;
        let target_platform = format!("linux/{arch}");
        let mut globals: BTreeMap<String, String> = [
            ("TARGETPLATFORM", target_platform.as_str()),
            ("BUILDPLATFORM", "linux/amd64"),
            ("TARGETOS", "linux"),
            ("BUILDOS", "linux"),
            ("TARGETARCH", arch),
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
            (self.out)(Say::Step(n, total, &i.text()))?;
            if i.kw == "FROM" {
                let w = words(&i.rest, esc, true, &|k| globals.get(k).cloned())?;
                let name = match w.as_slice() {
                    [_] => self.stages.len().to_string(),
                    [_, a, n] if a.eq_ignore_ascii_case("as") => n.clone(),
                    _ => return Err("FROM requires either one or three arguments".into()),
                };
                let platform = match i.flags.iter().find(|(k, _)| k == "platform") {
                    Some((_, v)) => words(v, esc, true, &|k| globals.get(k).cloned())?.concat(),
                    None => self.platform.clone(),
                };
                let mut img = self.base(&w[0], pull, esc, &platform)?;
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
            (self.out)(Say::Made(rec_id(&rec)))?;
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
        let mut next = img.clone();
        let is_meta = next.meta(i)?;
        let mut dep = format!("{parent}\0{}\0{:?}", i.text(), img.args);
        let mut copy = None;
        let mut mounts = Mounts::default();
        let mut wd = String::new();
        match i.kw.as_str() {
            _ if is_meta => {}
            "RUN" => {
                mounts = self.plan_mounts(img, i)?;
                for b in &mounts.binds {
                    dep += &b.hash(&self.ctx).map_err(text)?;
                }
            }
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
                (self.out)(Say::Cached)?;
                v
            }
            None => {
                self.hits = false; // like docker: the rest of the stage is made anew
                let failed = |e: io::Error| format!("{} failed: {e}", i.kw);
                let layer = if let Some(c) = &copy {
                    Some(c.layer(&store, &self.ctx).map_err(failed)?)
                } else if i.kw == "RUN" {
                    Some(self.run_step(img, i, mounts)?)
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
            "RUN" => img.command(i).join(" "),
            _ => format!("/bin/sh -c #(nop) {}", i.text()),
        };
        let created = done["created"].as_str().unwrap_or("");
        next.finish(&by, created, done["layer"].as_str());
        *img = next;
        Ok(key)
    }

    fn plan_mounts(&mut self, img: &Img, i: &Instr) -> Res<Mounts> {
        let store = self.d.store.clone();
        let mut m = Mounts::default();
        for (_, v) in i.flags.iter().filter(|(k, _)| k == "mount") {
            let v = img.one(v)?;
            let opts = v.split(',').map(|o| o.split_once('=').unwrap_or((o, "")));
            let opts: Vec<_> = opts.collect();
            let get = |names: &[&str]| {
                let o = opts.iter().find(|(k, _)| names.contains(k));
                o.map(|(_, v)| v.to_string())
            };
            let to = get(&["target", "dst", "destination"]);
            let at = to.as_ref().map(|t| img.abs(t));
            let need = || {
                at.clone()
                    .ok_or_else(|| format!("--mount={v} needs a target"))
            };
            match get(&["type"]).as_deref().unwrap_or("bind") {
                "bind" => {
                    let target = img.open(&store)?;
                    let src = match get(&["from"]) {
                        Some(f) => Some(self.stage(&f, img.esc)?.open(&store)?),
                        None => None,
                    };
                    let from = src.as_ref().unwrap_or(self.ctx.overlay());
                    let path = get(&["source", "src"]).unwrap_or("/".into());
                    let node = found(from, &path)
                        .ok_or_else(|| format!("--mount={v}: {path} does not exist"))?;
                    let items = vec![(node, real(&target, &need()?)?, Pick::default())];
                    let (perm, archives, made) = (Perm::default(), vec![], None);
                    m.binds.push(Copy {
                        src,
                        target,
                        perm,
                        items,
                        archives,
                        made,
                    });
                }
                "cache" => {
                    let at = need()?;
                    let id = get(&["id"]).unwrap_or_else(|| at.clone());
                    let n = |k| get(&[k]).and_then(|n| n.parse().ok()).unwrap_or(0);
                    let mode = get(&["mode"]).and_then(|m| u32::from_str_radix(&m, 8).ok());
                    let (uid, gid) = (n("uid"), n("gid"));
                    let vol = format!("buildcache-{}", &sha(&id)[..16]);
                    m.caches.push((vol, clean(&at), Perm { uid, gid, mode }));
                }
                "tmpfs" => {
                    let size = get(&["size"]).map(|s| format!("size={s}"));
                    m.tmpfs.insert(need()?, json!(size.unwrap_or_default()));
                }
                k @ ("secret" | "ssh") => {
                    let id = get(&["id"]).or_else(|| Some(to.as_ref()?.rsplit('/').next()?.into()));
                    let id = id.unwrap_or_default();
                    let data = if k == "ssh" { None } else { (self.secret)(&id) };
                    let env = get(&["env"]);
                    let Some(data) = data else {
                        if get(&["required"]).is_none_or(|r| r == "false" || r == "0") {
                            continue; // like BuildKit
                        }
                        return Err(format!("--mount={v}: the client has no {k} {id:?}"));
                    };
                    if at.is_some() || env.is_none() {
                        let file = Cleanup(store.tmp_path("secret"));
                        fs::write(&file.0, &data).map_err(text)?;
                        let to = at.unwrap_or_else(|| format!("/run/secrets/{id}"));
                        m.secrets.push((file, to));
                    }
                    if let Some(k) = env {
                        let v = String::from_utf8(data).map_err(text)?;
                        m.env.push(format!("{k}={v}"));
                    }
                }
                _ => return Err(format!("RUN --mount={v} {NO_BUILDKIT}")),
            }
        }
        Ok(m)
    }

    fn run_step(&mut self, img: &Img, i: &Instr, m: Mounts) -> Res<String> {
        let mut net = self.network.clone();
        for (k, v) in &i.flags {
            match k.as_str() {
                "network" => net = v.clone(),
                "mount" => {}
                _ => return Err(format!("RUN --{k}={v} {NO_BUILDKIT}")),
            }
        }
        let store = self.d.store.clone();
        let mut below = img.clone();
        for b in &m.binds {
            below.layers.push(b.layer(&store, &self.ctx).map_err(text)?);
        }
        let mut binds = Vec::new();
        for (vol, at, perm) in &m.caches {
            let ov = below.open(&store)?;
            let dir = real(&ov, &join(at))?;
            let l = pack::copy_layer(&store, &ov, std::slice::from_ref(&dir), &[], *perm);
            below.layers.push(l.map_err(text)?); // a new volume starts as a copy of it
            binds.push(format!("{vol}:{}", join(&dir)));
        }
        for (file, to) in &m.secrets {
            binds.push(format!("{}:{to}:ro", file.0.display()));
        }
        let rec = below.record();
        let name = self.pin(&rec)?;
        let argv = img.command(i);
        let args = img.args.iter().map(|(k, v)| format!("{k}={v}"));
        let c = &img.cfg["config"];
        let cfg = json!({"Image": name, "_ImageName": name, "Entrypoint": [], "Cmd": argv,
            "Env": args.chain(img.env()).chain(m.env).collect::<Vec<_>>(), "WorkingDir": c["WorkingDir"],
            "User": c["User"], "Labels": {}, "HostConfig": {"NetworkMode": net, "ExtraHosts": self.hosts, "Binds": binds, "Tmpfs": m.tmpfs}});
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
        (self.out)(Say::Running(c.cid()))?;
        self.d.join_create_networks(c).map_err(|e| e.1)?;
        let (_, rx) = c.subscribe(false, true);
        c.start(self.d)?;
        c.close_stdin();
        use std::sync::mpsc::RecvTimeoutError::*;
        while let Some(rx) = &rx {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok((_, data, _)) => (self.out)(Say::Log(&data))?,
                Err(Timeout) => (self.out)(Say::Idle)?,
                Err(Disconnected) => break,
            }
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

    /// What `--from` names: a stage by number or name, or an image.
    fn stage(&mut self, name: &str, esc: char) -> Res<Img> {
        let nth = name.parse::<usize>().ok().and_then(|n| self.stages.get(n));
        match nth {
            Some((_, i)) => Ok(i.clone()),
            None => self.base(name, false, esc, &self.platform.clone()),
        }
    }

    fn plan_copy(&mut self, img: &Img, i: &Instr) -> Res<Copy> {
        let store = self.d.store.clone();
        let target = img.open(&store)?;
        let mut perm = Perm::default();
        let (mut src, mut sum) = (None, None);
        let (mut pick, mut parents) = (Pick::default(), false);
        for (k, v) in &i.flags {
            let v = img.one(v)?;
            match k.as_str() {
                "from" => src = Some(self.stage(&v, img.esc)?.open(&store)?),
                "checksum" if i.kw == "ADD" => sum = Some(v),
                "chown" => (perm.uid, perm.gid) = chown(&target, &v)?,
                "chmod" => {
                    let m = u32::from_str_radix(&v, 8).ok().filter(|m| *m <= 0o7777);
                    perm.mode = Some(m.ok_or(format!("invalid --chmod={v}, it must be octal"))?);
                }
                "link" => {}
                "parents" if i.kw == "COPY" => parents = v != "false",
                // shortcut: not for what ADD unpacks; neither does BuildKit
                "exclude" => pick.exclude(&v)?,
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
        let mut trees = Vec::new();
        let (mut hits, mut names, mut files) = (Vec::new(), Vec::new(), Vec::new());
        let mut docs = i.docs.iter();
        for p in pats {
            let web = i.kw == "ADD" && (p.starts_with("http://") || p.starts_with("https://"));
            let doc = docs.as_slice().first().filter(|_| is_doc(p));
            if doc.is_none() && !web && parents {
                trees.extend(pick.parents(from, p)?);
                continue;
            }
            if doc.is_none() && !web {
                hits.extend(sources(from, p)?);
                continue;
            }
            let tmp = store.tmp_path("add");
            let _gone = Cleanup(tmp.clone());
            let mut f = fs::File::create_new(&tmp).map_err(text)?;
            if let Some(d) = doc {
                docs.next();
                let mut t = d.text();
                if !d.quoted {
                    t = vars(&t, img.esc, &|k| img.get(k))?;
                }
                f.write_all(t.as_bytes()).map_err(text)?;
                names.push(d.name.clone());
            } else {
                // shortcut: loaded again by each build, also when the step is in the cache
                registry::download(p, &mut f).map_err(|e| format!("ADD failed: {e}"))?;
                let path = p.split(['?', '#']).next().unwrap_or(p);
                let name = path
                    .splitn(4, '/')
                    .nth(3)
                    .and_then(|p| p.rsplit('/').next());
                names.push(name.unwrap_or("").to_string());
            }
            drop(f);
            let mut f = fs::File::open(&tmp).map_err(text)?;
            let hash = hex(&copy_hashing(&mut f, &mut io::sink()).map_err(text)?.0);
            if let Some(s) = sum
                .as_ref()
                .filter(|s| web && **s != format!("sha256:{hash}"))
            {
                return Err(format!(
                    "ADD failed: {p} has the digest sha256:{hash}, not {s}"
                ));
            }
            files.push((if web { 0o600 } else { 0o644 }, tmp, _gone));
        }
        let slash = dest.ends_with('/') || dest.ends_with("/.") || dest == ".";
        if hits.len() + files.len() > 1 && !slash {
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
            items.push((n, to, pick.clone()));
        }
        for (n, name, p) in trees {
            items.push((n, [&at[..], &[name]].concat(), p));
        }
        let mut made = None;
        if !files.is_empty() {
            let open = |(mode, p, _): &(u32, PathBuf, Cleanup)| Ok((*mode, fs::File::open(p)?));
            let open: io::Result<Vec<_>> = files.iter().map(open).collect();
            let u = open
                .and_then(|f| Unpacked::of_files(&store, f))
                .map_err(text)?;
            let mut list = Vec::new();
            for (k, name) in names.into_iter().enumerate() {
                let n = found(u.overlay(), &k.to_string()).ok_or("lost a file")?;
                let mut to = at.clone();
                if into && name.is_empty() {
                    return Err("cannot determine filename from the URL".into());
                }
                if into {
                    to.push(name.into_bytes());
                }
                list.push((n, to));
            }
            made = Some((u, list));
        }
        Ok(Copy {
            src,
            target,
            perm,
            items,
            archives,
            made,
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
    let Some(src) = text_file(&ctx, file)? else {
        return err(500, format!("Cannot locate specified Dockerfile: {file}"));
    };
    match parse(&src) {
        Err(e) => return err(400, format!("dockerfile parse error: {e}")),
        Ok((v, _)) if v.is_empty() => {
            return err(400, format!("the Dockerfile ({file}) cannot be empty"));
        }
        Ok(_) => {}
    }
    if let Err(e) = arch(q("platform")) {
        return err(400, e);
    }
    stream_head(conn.as_mut(), 200, "application/json")?;
    let args = obj("buildargs");
    let args = args.as_object().into_iter().flatten();
    let auths: Value = req
        .headers
        .get("x-registry-config")
        .and_then(|h| serde_json::from_slice(&unbase64(h)?).ok())
        .unwrap_or_default();
    let quiet = req.flag("q");
    let mut say = |s: Say| {
        let s = match s {
            Say::Step(Some(n), total, i) => format!("Step {n}/{total} : {i}\n"),
            Say::Step(None, _, i) => format!("# Executing ONBUILD trigger\n{i}\n"),
            Say::Cached => " ---> Using cache\n".into(),
            Say::Running(cid) => format!(" ---> Running in {cid}\n"),
            Say::Made(id) => format!(" ---> {}\n", &id[7..19]),
            Say::Log(b) => String::from_utf8_lossy(b).into_owned(),
            Say::Idle => return Ok(()),
        };
        if quiet {
            return Ok(());
        }
        writeln!(conn, "{}", json!({"stream": s})).map_err(|e| format!("client gone: {e}"))
    };
    let job = Job {
        ctx,
        src: &src,
        target: q("target"),
        cache: !req.flag("nocache"),
        pull: req.flag("pull"),
        args: args
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .collect(),
        labels: obj("labels"),
        network: q("networkmode"),
        platform: q("platform"),
        hosts: strs(&obj("extrahosts")),
        tags: &req.all("t"),
        auth: &|registry| {
            let mut all = auths.as_object().into_iter().flatten();
            let mine = all.find(|(k, _)| host_of(k) == host_of(registry));
            mine.map_or(Auth::Anonymous, |(_, v)| Auth::from_json(v))
        },
        secret: &|_| None,
    };
    match make(d, job, &mut say) {
        Ok((rec, names)) => {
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
/// `--change` of commit and import.
fn changes(img: &mut Img, req: &Req) -> Res<()> {
    for change in req.all("changes").iter().flat_map(|c| c.lines()) {
        if !img.meta(&Instr::new(change))? {
            return Err(format!("invalid change: {change}"));
        }
    }
    Ok(())
}

/// `docker import`: a file tree as an image with one layer.
pub fn import(d: &Daemon, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let q = |k: &str| req.query.get(k).map_or("", |s| s.as_str());
    let from = q("fromSrc");
    let mut img = Img::scratch('\\');
    if let Err(e) = changes(&mut img, req) {
        return err(400, e);
    }
    let web = from.starts_with("http://") || from.starts_with("https://");
    let tmp = Cleanup(d.store.tmp_path("import"));
    let layer = match &req.spool {
        _ if web => fs::File::create_new(&tmp.0)
            .and_then(|mut f| registry::download(from, &mut f))
            .and_then(|()| pack::import_layer(&d.store, || fs::File::open(&tmp.0))),
        Some(s) if from == "-" => pack::import_layer(&d.store, || s.open()),
        _ => return err(400, format!("cannot import from \"{from}\"")),
    };
    let layer = match layer {
        Ok(l) => l,
        Err(e) => return err(500, format!("cannot import: {e}")),
    };
    img.finish("", &now(), Some(&layer));
    if let Some(h) = img.cfg["history"][0].as_object_mut() {
        let m = Some(q("message")).filter(|m| !m.is_empty());
        let m = m.map_or(format!("Imported from {from}"), String::from);
        h.insert("comment".into(), json!(m));
    }
    let rec = img.record();
    let name = match (q("repo"), q("tag")) {
        (r, t) if r.is_empty() || t.is_empty() => r.to_string(),
        (r, t) => format!("{r}:{t}"),
    };
    if let Err(e) = tag_all(d, &rec, &[&name]) {
        return err(500, e);
    }
    d.event(
        "image",
        "import",
        rec_id(&rec),
        json!({"name": rec_id(&rec)}),
    );
    stream_head(conn.as_mut(), 200, "application/json")?;
    writeln!(conn, "{}", json!({"status": rec_id(&rec)}))?;
    Ok(Done)
}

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
    if let Err(e) = changes(&mut img, req) {
        return err(400, e);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What BuildKit of docker 29 copied for the same lines.
    #[test]
    fn copy_exclude_and_parents() {
        let dir = std::env::temp_dir().join(format!("wl-pick-{}", std::process::id()));
        let store = Store::new(&dir).unwrap();
        let mut b = tar::Builder::new(Vec::new());
        for f in "a/b/c/f.txt a/b/g.md a/h.md a/node/x/i.js d/k.md top.md".split(' ') {
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            h.set_mode(0o644);
            b.append_data(&mut h, f, &b"x"[..]).unwrap();
        }
        let tar = dir.join("ctx.tar");
        fs::write(&tar, b.into_inner().unwrap()).unwrap();
        let u = Unpacked::new(&store, fs::File::open(&tar).unwrap()).unwrap();
        let ctx = u.overlay();
        let none = pack::open_layers(&store, &[]).unwrap();
        // the names the line leaves, those of files and of empty directories
        let copy = |not: &[&str], parents: bool, what: &str| -> Res<String> {
            let mut p = Pick::default();
            not.iter().try_for_each(|n| p.exclude(n))?;
            let l = if parents {
                p.parents(ctx, what)?
            } else {
                vec![(found(ctx, what).unwrap(), b"o".to_vec(), p)]
            };
            let keep: Vec<_> = (l.iter().map(|(_, _, p)| p))
                .map(|p| move |at: &[Vec<u8>]| p.keeps(at))
                .collect();
            let items: Vec<_> = (l.iter().zip(&keep))
                .map(|((n, to, _), k)| (ctx, n.clone(), vec![to.clone()], k as &pack::Keep))
                .collect();
            let layer = pack::copy_layer(&store, &none, &[], &items, Perm::default());
            let ov = pack::open_layers(&store, &[layer.map_err(text)?]).map_err(text)?;
            fn leaves(ov: &Overlay, n: &Node, at: &str, out: &mut Vec<String>) {
                let mut l = ov.readdir(n).unwrap();
                l.sort_by(|a, b| a.0.cmp(&b.0));
                if l.is_empty() {
                    out.push(format!("{at}/"));
                }
                for (name, c) in l {
                    let at = format!("{at}/{}", String::from_utf8(name).unwrap());
                    match c.inode.is_dir() {
                        true => leaves(ov, &c, &at, out),
                        false => out.push(at),
                    }
                }
            }
            let mut out = Vec::new();
            leaves(&ov, &ov.root().unwrap(), "", &mut out);
            let short = |s: String| s.trim_start_matches("/o").trim_start_matches('/').into();
            Ok(out
                .into_iter()
                .map(short)
                .collect::<Vec<String>>()
                .join(" "))
        };
        for (not, want) in [
            (&["*.md"][..], "b/c/f.txt b/g.md node/x/i.js"),
            (&["**/*.md"], "b/c/f.txt node/x/i.js"),
            (&["**.md"], "b/c/f.txt node/x/i.js"),
            (&["b"], "h.md node/x/i.js"),
            (&["b/"], "h.md node/x/i.js"),
            (&["a/../b"], "h.md node/x/i.js"),
            (&["/b"], "b/c/f.txt b/g.md h.md node/x/i.js"),
            (&["a/b"], "b/c/f.txt b/g.md h.md node/x/i.js"),
            (&[""], "b/c/f.txt b/g.md h.md node/x/i.js"),
            (&["b/c"], "b/g.md h.md node/x/i.js"),
            (&["b/**"], "b/ h.md node/x/i.js"),
            (&["**/x"], "b/c/f.txt b/g.md h.md node/"),
            (&["**/f.txt"], "b/c/ b/g.md h.md node/x/i.js"),
            (&["**/*.md", "!h.md"], "b/c/f.txt h.md node/x/i.js"),
            (&["b", "!b/g.md"], "b/g.md h.md node/x/i.js"),
            (&["**"], ""),
        ] {
            assert_eq!(copy(not, false, "a").unwrap(), want, "{not:?}");
        }
        assert_eq!(copy(&["*.md"], false, "top.md").unwrap(), "");
        for (not, what, want) in [
            (&[][..], "a/b/c/f.txt", "a/b/c/f.txt"),
            (&[], "a/**/*.md", "a/b/g.md a/h.md"),
            (&[], "**/*.md", "a/b/g.md a/h.md d/k.md top.md"),
            (&[], "a/**/c", "a/b/c/f.txt"),
            (&[], "a/*/c", "a/b/c/f.txt"),
            (&[], "a/[bh]*", "a/b/c/f.txt a/b/g.md a/h.md"),
            (&[], "a/./b/c", "b/c/f.txt"),
            (&[], "a/b/./c/f.txt", "c/f.txt"),
            (&[], "./a/h.md", "a/h.md"),
            (&[], "/a/h.md", "a/h.md"),
            (&[], "../a/h.md", "a/h.md"),
            (&[], "nothere/*", ""),
            (&["**/*.md"], "a", "a/b/c/f.txt a/node/x/i.js"),
            (&["h.md", "a/b"], "a", "a/h.md a/node/x/i.js"),
            (&["a/b/**"], "a/b", "a/b/"),
            (&["c/f.txt"], "a/./b", "b/c/f.txt b/g.md"),
            (&["b/c/f.txt"], "a/./b", "b/c/ b/g.md"),
        ] {
            assert_eq!(copy(not, true, what).unwrap(), want, "{not:?} {what}");
        }
        for (not, what) in [
            (&[][..], "nothere"),
            (&[], "."),
            (&["top.md"], "top.md"),
            (&["!"], "a"),
            (&["["], "a"),
        ] {
            assert!(copy(not, true, what).is_err(), "{not:?} {what}");
        }
        let _ = fs::remove_dir_all(dir);
    }
}
