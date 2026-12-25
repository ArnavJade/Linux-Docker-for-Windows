//! OCI Distribution v1.1 / Docker Registry v2: pulls and pushes images (anonymous, basic and token logins; see creds.rs).
//! Resolves image indexes to linux/amd64 (or arm64), verifies every manifest/config/layer SHA-256,
//! and extracts layers into the blob store + per-layer redb.
use crate::creds::{Auth, base64, host_of};
use crate::layer::{Layer, extract_tar};
use crate::store::{Store, copy_hashing, exists, hex, sha256_bytes};
use serde_json::{Value, json};
use sha2::{Digest, Sha256 as Hasher};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, Write};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repo: String,
    /// Tag or `sha256:` digest.
    pub reference: String,
}

impl ImageRef {
    pub fn parse(s: &str) -> ImageRef {
        let (rest, digest) = match s.split_once('@') {
            Some((r, d)) => (r, Some(d.to_string())),
            None => (s, None),
        };
        let (mut registry, mut repo) = match rest.split_once('/') {
            Some((first, tail))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), tail.to_string())
            }
            _ => ("docker.io".to_string(), rest.to_string()),
        };
        let mut tag = "latest".to_string();
        if let Some(i) = repo.rfind(':')
            && !repo[i..].contains('/')
        {
            tag = repo[i + 1..].to_string();
            repo.truncate(i);
        }
        if registry == "docker.io" && !repo.contains('/') {
            repo = format!("library/{repo}");
        }
        if registry == "docker.io" {
            registry = "registry-1.docker.io".to_string();
        }
        ImageRef {
            registry,
            repo,
            reference: digest.unwrap_or(tag),
        }
    }

    /// Short user-facing name used as the image record key ("alpine:3.20").
    pub fn name(&self) -> String {
        let sep = if self.reference.starts_with("sha256:") {
            '@'
        } else {
            ':'
        };
        if self.registry == "registry-1.docker.io" {
            let r = self.repo.strip_prefix("library/").unwrap_or(&self.repo);
            format!("{r}{sep}{}", self.reference)
        } else {
            format!("{}/{}{sep}{}", self.registry, self.repo, self.reference)
        }
    }
}

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// How often a request is tried in vain before we give up.
const TRIES: u32 = 6;

struct Client {
    agent: ureq::Agent,
    r: ImageRef,
    auth: Auth,
    /// The `Authorization` header the registry asked for.
    header: Option<String>,
    /// What to ask a token for: "pull" or "pull,push".
    scope: &'static str,
}

/// What a request sends.
#[derive(Clone, Copy)]
enum Body<'a> {
    Bytes(&'a [u8]),
    File(&'a std::path::Path),
}

/// Docker's rule for registries on this machine: no TLS.
fn is_local(host: &str) -> bool {
    let h = host.rsplit_once(':').map_or(host, |(h, _)| h);
    h == "localhost" || h.parse().is_ok_and(|i: std::net::Ipv4Addr| i.is_loopback())
}

/// `Bearer realm="..",scope="a:b:pull,push"` -> its parameters.
fn params(challenge: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    let mut rest = challenge.split_once(' ').map_or("", |(_, r)| r);
    while let Some((k, r)) = rest.split_once('=') {
        let k = k.trim_matches([',', ' ']).to_ascii_lowercase();
        let (val, r) = match r.strip_prefix('"') {
            Some(q) => q.split_once('"').unwrap_or((q, "")),
            None => r.split_once(',').unwrap_or((r, "")),
        };
        v.push((k, val.to_string()));
        rest = r;
    }
    v
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                // Windows' own, not a list we bring: it also has what a company adds for its
                // proxy, and finds a way when a site's chain ends at an older root (gcr.io)
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .user_agent("winlinux/0.1")
        .build()
        .into()
}

/// Writes what `url` answers to `to` (`ADD URL`).
pub fn download(url: &str, to: &mut impl io::Write) -> io::Result<()> {
    let r = agent().get(url).call().map_err(io::Error::other)?;
    if !r.status().is_success() {
        return Err(io::Error::other(format!("{url}: status {}", r.status())));
    }
    io::copy(&mut r.into_body().into_reader(), to)?;
    Ok(())
}

impl Client {
    fn new(r: ImageRef, auth: Auth) -> Client {
        // ureq does not send `Authorization` on to another host after a redirect
        let agent = agent();
        let header = match &auth {
            Auth::Bearer(t) => Some(format!("Bearer {t}")),
            _ => None,
        };
        Client {
            agent,
            r,
            auth,
            header,
            scope: "pull",
        }
    }

    fn base(&self) -> String {
        let s = if is_local(&self.r.registry) {
            "http"
        } else {
            "https"
        };
        format!("{s}://{}/v2/", self.r.registry)
    }

    fn get(
        &mut self,
        path: &str,
        accept: &str,
        from: u64,
    ) -> io::Result<ureq::http::Response<ureq::Body>> {
        let url = format!("{}{}/{path}", self.base(), self.r.repo);
        self.get_url(&url, accept, from)
    }

    /// GET with login, and again after errors that may pass. `from` > 0: the rest of a blob.
    fn get_url(
        &mut self,
        url: &str,
        accept: &str,
        from: u64,
    ) -> io::Result<ureq::http::Response<ureq::Body>> {
        let (mut tries, mut logged_in) = (0, false);
        loop {
            let mut req = self.agent.get(url).header("Accept", accept);
            if let Some(h) = &self.header {
                req = req.header("Authorization", h);
            }
            if from > 0 {
                req = req.header("Range", format!("bytes={from}-"));
            }
            tries += 1;
            let (e, wait) = match req.call() {
                Ok(r) if r.status().is_success() => return Ok(r),
                Ok(r) if r.status() == 401 && !logged_in => {
                    logged_in = true; // or once more: tokens expire during a long pull
                    self.header = Some(self.log_in(&r)?);
                    continue;
                }
                Ok(r) if r.status() == 401 || r.status() == 403 => {
                    return Err(err(format!(
                        "GET {url}: access denied, the image may not exist or need `docker login`"
                    )));
                }
                Ok(r) if r.status() == 429 || r.status().is_server_error() => {
                    let after = r.headers().get("retry-after");
                    let after = after.and_then(|v| v.to_str().ok()?.parse().ok());
                    (format!("HTTP {}", r.status()), after)
                }
                Ok(r) => return Err(err(format!("GET {url}: HTTP {}", r.status()))),
                Err(e) => (e.to_string(), None),
            };
            // shortcut: a registry that wants more than a minute of patience gets an error
            if tries >= TRIES || wait.is_some_and(|s: u64| s > 60) {
                return Err(err(format!("GET {url}: {e}")));
            }
            std::thread::sleep(pause(tries, wait));
        }
    }

    /// Any other request, with login; the caller looks at the status.
    /// shortcut: not tried again after errors that may pass; the user can push again, what
    /// is there is not sent twice.
    fn send(
        &mut self,
        method: &str,
        url: &str,
        ctype: &str,
        body: Body,
    ) -> io::Result<ureq::http::Response<ureq::Body>> {
        let fail = |e: String| err(format!("{method} {url}: {e}"));
        let mut logged_in = false;
        loop {
            let mut req = ureq::http::Request::builder().method(method).uri(url);
            if !ctype.is_empty() {
                req = req.header("Content-Type", ctype);
            }
            // the place for an upload may be on another server, which must not get the login
            let own = url.starts_with(self.base().trim_end_matches("v2/"));
            if let Some(h) = self.header.as_ref().filter(|_| own) {
                req = req.header("Authorization", h);
            }
            let bad = |e: ureq::http::Error| fail(e.to_string());
            let r = match body {
                Body::Bytes([]) => self.agent.run(req.body(()).map_err(bad)?),
                Body::Bytes(b) => self.agent.run(req.body(b).map_err(bad)?),
                Body::File(p) => self.agent.run(req.body(File::open(p)?).map_err(bad)?),
            };
            let r = r.map_err(|e| fail(e.to_string()))?;
            if r.status() != 401 || logged_in || !own {
                return Ok(r);
            }
            logged_in = true;
            self.header = Some(self.log_in(&r)?);
        }
    }

    /// Uploads a blob unless the repository has it; true if it was sent.
    fn upload(&mut self, digest: &str, body: Body) -> io::Result<bool> {
        let blobs = format!("{}{}/blobs/", self.base(), self.r.repo);
        let there = self.send("HEAD", &format!("{blobs}{digest}"), "", Body::Bytes(b""))?;
        if there.status().is_success() {
            return Ok(false);
        }
        let start = self.send("POST", &format!("{blobs}uploads/"), "", Body::Bytes(b""))?;
        let start = done(start)?;
        let to = start
            .headers()
            .get("location")
            .and_then(|l| l.to_str().ok());
        let to = to.ok_or_else(|| err("upload without a location"))?;
        let root = self.base();
        let root = root.trim_end_matches("/v2/");
        let to = if to.starts_with('/') {
            format!("{root}{to}")
        } else {
            to.to_string()
        };
        let and = if to.contains('?') { '&' } else { '?' };
        let url = format!("{to}{and}digest={digest}");
        done(self.send("PUT", &url, "application/octet-stream", body)?)?;
        Ok(true)
    }

    /// Answers the 401 `r`: the `Authorization` header for the next request.
    fn log_in(&self, r: &ureq::http::Response<ureq::Body>) -> io::Result<String> {
        let all = r.headers().get_all("www-authenticate");
        let all: Vec<&str> = all.iter().filter_map(|v| v.to_str().ok()).collect();
        let find = |scheme: &str| {
            let is = |c: &&&str| {
                c.get(..6)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(scheme))
            };
            all.iter().find(is).copied()
        };
        if let Some(c) = find("bearer") {
            return self.fetch_token(c).map(|t| format!("Bearer {t}"));
        }
        match (find("basic"), &self.auth) {
            (Some(_), Auth::Basic(u, p)) => {
                Ok(format!("Basic {}", base64(format!("{u}:{p}").as_bytes())))
            }
            (Some(_), _) => Err(err(format!(
                "{} needs a login: run `docker login {}`",
                self.r.registry, self.r.registry
            ))),
            _ => Err(err(format!("unsupported auth challenge: {all:?}"))),
        }
    }

    /// Token from a `Bearer realm="..",service="..",scope=".."` challenge.
    fn fetch_token(&self, challenge: &str) -> io::Result<String> {
        let p = params(challenge);
        let get = |k: &str| p.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        let realm = get("realm").ok_or_else(|| err("auth challenge without realm"))?;
        // the registry names the server that gets the password: never in clear text
        if !realm.starts_with("https://") && !is_local(&self.r.registry) {
            return Err(err(format!("refusing to log in at {realm}: not https")));
        }
        let mut q = vec![("service", get("service").unwrap_or("").to_string())];
        if !self.r.repo.is_empty() {
            q.push((
                "scope",
                format!("repository:{}:{}", self.r.repo, self.scope),
            ));
        }
        let resp = if let Auth::Identity(t) = &self.auth {
            q.extend([
                ("grant_type", "refresh_token".to_string()),
                ("client_id", "winlinux".to_string()),
                ("refresh_token", t.clone()),
            ]);
            self.agent.post(realm).send_form(q)
        } else {
            let mut req = self.agent.get(realm).query_pairs(q);
            if let Auth::Basic(u, p) = &self.auth {
                let h = base64(format!("{u}:{p}").as_bytes());
                req = req.header("Authorization", format!("Basic {h}"));
            }
            req.call()
        };
        let mut resp = resp.map_err(|e| err(format!("token: {e}")))?;
        if resp.status() == 401 || resp.status() == 403 {
            return Err(err("unauthorized: incorrect username or password"));
        }
        if !resp.status().is_success() {
            return Err(err(format!("token endpoint HTTP {}", resp.status())));
        }
        let v: Value = resp
            .body_mut()
            .read_json()
            .map_err(|e| err(format!("token json: {e}")))?;
        v["token"]
            .as_str()
            .or(v["access_token"].as_str())
            .map(str::to_string)
            .ok_or_else(|| err("token response without token"))
    }

    fn get_json(
        &mut self,
        path: &str,
        accept: &str,
        expect_digest: Option<&str>,
    ) -> io::Result<(Value, String)> {
        let mut resp = self.get(path, accept, 0)?;
        let body = resp
            .body_mut()
            .with_config()
            .limit(16 << 20)
            .read_to_vec()
            .map_err(|e| err(e.to_string()))?;
        let digest = format!("sha256:{}", hex(&sha256_bytes(&body)));
        if let Some(d) = expect_digest
            && d != digest
        {
            return Err(err(format!("digest mismatch for {path}: got {digest}")));
        }
        Ok((
            serde_json::from_slice(&body).map_err(|e| err(e.to_string()))?,
            digest,
        ))
    }

    /// Downloads a blob to `dst`, verifying its sha256 digest (deletes `dst` on mismatch).
    /// A broken transfer goes on where it stopped.
    /// shortcut: only within this pull; a new one loads the blob from the start.
    fn download(&mut self, digest: &str, dst: &std::path::Path) -> io::Result<u64> {
        let r = self.download_to(digest, File::create(dst)?);
        if r.is_err() {
            let _ = fs::remove_file(dst);
        }
        r
    }

    fn download_to(&mut self, digest: &str, mut f: File) -> io::Result<u64> {
        let (mut hash, mut n, mut in_vain) = (Hasher::new(), 0u64, 0);
        loop {
            let resp = self.get(&format!("blobs/{digest}"), "*/*", n)?;
            if n > 0 && resp.status() != 206 {
                (hash, n) = (Hasher::new(), 0); // no ranges here: from the start
                f.set_len(0)?;
                f.seek(io::SeekFrom::Start(0))?;
            }
            let len = resp.headers().get("content-length");
            let len = len.and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
            let (end, start) = (len.map(|l| n + l), n);
            let mut body = resp.into_body().into_reader();
            let mut buf = vec![0u8; 256 * 1024];
            let broken = loop {
                match body.read(&mut buf) {
                    Ok(0) if end.is_some_and(|e| n < e) => break err("connection closed early"),
                    Ok(0) => {
                        if format!("sha256:{}", hex(&hash.finalize())) != digest {
                            return Err(err(format!("blob digest mismatch: expected {digest}")));
                        }
                        return Ok(n);
                    }
                    Ok(k) => {
                        hash.update(&buf[..k]);
                        f.write_all(&buf[..k])?;
                        n += k as u64;
                    }
                    Err(e) => break e,
                }
            };
            in_vain = if n > start { 0 } else { in_vain + 1 };
            if in_vain >= TRIES {
                return Err(broken);
            }
            std::thread::sleep(pause(in_vain, None));
        }
    }
}

/// Before try number `tries` + 1: what the server says, or 0.5, 1, 2, 4, ... s, a little
/// different for each process.
fn pause(tries: u32, server: Option<u64>) -> Duration {
    let own = 250u64 << tries.min(6);
    Duration::from_millis(server.map_or(own, |s| s * 1000) + std::process::id() as u64 % 250)
}

/// An answer that must be a success; else what the registry says went wrong.
fn done(mut r: ureq::http::Response<ureq::Body>) -> io::Result<ureq::http::Response<ureq::Body>> {
    if r.status().is_success() {
        return Ok(r);
    }
    let v: Value = r.body_mut().read_json().unwrap_or_default();
    let why = v["errors"][0]["message"].as_str().unwrap_or("");
    Err(match r.status().as_u16() {
        401 | 403 => err("denied: requested access to the resource is denied"),
        s => err(format!("the registry answered HTTP {s} {why}")),
    })
}

/// Sends the image `rec` to where its name `image` says; returns the manifest's digest and
/// size. Layers are packed anew, as in `pack::save`.
/// shortcut: a layer that came from the same registry is packed and sent too.
pub fn push(
    store: &Store,
    rec: &Value,
    image: &str,
    auth: impl FnOnce(&str) -> Auth,
    log: &mut dyn FnMut(&str, &str),
) -> io::Result<(String, usize)> {
    let r = ImageRef::parse(image);
    let mut c = Client::new(r.clone(), auth(&r.registry));
    c.scope = "pull,push";
    let (mut diffs, mut layers) = (Vec::new(), Vec::new());
    for l in rec["layers"].as_array().into_iter().flatten() {
        let l = l.as_str().unwrap_or("").trim_start_matches("sha256:");
        let id = l.get(..12).unwrap_or(l);
        log(id, "Preparing");
        let tmp = crate::pack::Cleanup(store.tmp_path("push"));
        let gz = flate2::write::GzEncoder::new(File::create(&tmp.0)?, flate2::Compression::fast());
        let mut w = Tee(gz, Hasher::new());
        crate::pack::export_layer(store, &Layer::open_ro(&store.layer_db_path(l))?, &mut w)?;
        w.0.finish()?.flush()?;
        diffs.push(format!("sha256:{}", hex(&w.1.finalize())));
        let (h, size) = copy_hashing(&mut File::open(&tmp.0)?, &mut io::sink())?;
        let digest = format!("sha256:{}", hex(&h));
        log(id, "Pushing");
        let sent = c.upload(&digest, Body::File(&tmp.0))?;
        log(
            id,
            if sent {
                "Pushed"
            } else {
                "Layer already exists"
            },
        );
        layers.push(
            json!({"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
            "size": size, "digest": digest}),
        );
    }
    let mut cfg = rec["config"].clone();
    cfg["rootfs"] = json!({"type": "layers", "diff_ids": diffs});
    let cfg = cfg.to_string();
    let digest = format!("sha256:{}", hex(&sha256_bytes(cfg.as_bytes())));
    c.upload(&digest, Body::Bytes(cfg.as_bytes()))?;
    const TYPE: &str = "application/vnd.docker.distribution.manifest.v2+json";
    let m = json!({"schemaVersion": 2, "mediaType": TYPE, "layers": layers,
        "config": {"mediaType": "application/vnd.docker.container.image.v1+json",
            "size": cfg.len(), "digest": digest}});
    let m = m.to_string();
    let url = format!("{}{}/manifests/{}", c.base(), r.repo, r.reference);
    done(c.send("PUT", &url, TYPE, Body::Bytes(m.as_bytes()))?)?;
    Ok((
        format!("sha256:{}", hex(&sha256_bytes(m.as_bytes()))),
        m.len(),
    ))
}

/// Writes on and hashes what goes through.
struct Tee<W>(W, Hasher);
impl<W: Write> Write for Tee<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.0.write(b)?;
        self.1.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// `docker login`: does the registry accept `auth`?
pub fn check_login(registry: &str, auth: Auth) -> io::Result<()> {
    let registry = match host_of(registry) {
        "" | "docker.io" => "registry-1.docker.io",
        h => h,
    };
    let r = ImageRef {
        registry: registry.into(),
        repo: String::new(),
        reference: String::new(),
    };
    let mut c = Client::new(r, auth);
    let url = c.base();
    c.get_url(&url, "*/*", 0).map(|_| ())
}

/// Wraps a layer blob in the right decompressor by sniffing magic bytes.
pub fn decompress(f: File) -> io::Result<Box<dyn Read>> {
    let mut r = BufReader::with_capacity(1 << 20, f);
    let magic = io::BufRead::fill_buf(&mut r)?;
    Ok(if magic.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::bufread::MultiGzDecoder::new(r))
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(ruzstd::decoding::StreamingDecoder::new(r).map_err(|e| err(format!("zstd: {e}")))?)
    } else {
        Box::new(r)
    })
}

/// The name under which the image for `platform` is stored.
pub fn on_platform(image: &str, platform: Option<&str>) -> Result<String, String> {
    match platform {
        None | Some("" | "linux/amd64" | "linux/amd64/v1" | "linux/x86_64") => {
            Ok(image.to_string())
        }
        Some("linux/arm64" | "linux/arm64/v8") => {
            let name = ImageRef::parse(image).name();
            Ok(format!("{name}#arm64"))
        }
        Some(p) => Err(format!("unsupported platform {p}")),
    }
}

/// Pulls `image` into the store and writes its record; returns the record. `auth` gets the
/// registry's host. A `#arm64` behind the name takes that platform, and the record keeps the
/// suffix, apart from the amd64 image.
pub fn pull(
    store: &Store,
    image: &str,
    auth: impl FnOnce(&str) -> Auth,
    log: &mut dyn FnMut(&str),
) -> io::Result<Value> {
    let (image, arch) = image.split_once('#').unwrap_or((image, "amd64"));
    let r = ImageRef::parse(image);
    let mut c = Client::new(r.clone(), auth(&r.registry));
    let (mut manifest, mut mdigest) =
        c.get_json(&format!("manifests/{}", r.reference), ACCEPT, None)?;
    if let Some(list) = manifest["manifests"].as_array() {
        let pick = list
            .iter()
            .find(|m| m["platform"]["os"] == "linux" && m["platform"]["architecture"] == arch)
            .ok_or_else(|| err(format!("{image}: no linux/{arch} manifest")))?;
        let d = pick["digest"]
            .as_str()
            .ok_or_else(|| err("index entry without digest"))?
            .to_string();
        (manifest, mdigest) = c.get_json(&format!("manifests/{d}"), ACCEPT, Some(&d))?;
    }
    let cdigest = manifest["config"]["digest"]
        .as_str()
        .ok_or_else(|| err("manifest without config"))?
        .to_string();
    let (config, _) = c.get_json(&format!("blobs/{cdigest}"), "*/*", Some(&cdigest))?;
    if config["architecture"] != arch || config["os"] != "linux" {
        return Err(err(format!(
            "{image}: image is {}/{}, need linux/{arch}",
            config["os"], config["architecture"]
        )));
    }
    let mut layers = Vec::new();
    for l in manifest["layers"]
        .as_array()
        .ok_or_else(|| err("manifest without layers"))?
    {
        let d = l["digest"]
            .as_str()
            .ok_or_else(|| err("layer without digest"))?;
        let h = d
            .strip_prefix("sha256:")
            .ok_or_else(|| err(format!("unsupported digest {d}")))?;
        let db = store.layer_db_path(h);
        if exists(&db) {
            log(&format!("{}: already present", &h[..12]));
        } else {
            let tmp = store.tmp_path("dl");
            let n = c.download(d, &tmp)?;
            log(&format!("{}: downloaded {n} bytes, extracting", &h[..12]));
            let stats = File::open(&tmp)
                .and_then(decompress)
                .and_then(|rd| extract_tar(store, rd, &db));
            let _ = fs::remove_file(&tmp);
            let stats = stats?;
            log(&format!(
                "{}: {} entries, {} whiteouts, {} bytes",
                &h[..12],
                stats.entries,
                stats.whiteouts,
                stats.bytes
            ));
            for s in &stats.skipped {
                log(&format!("  skipped: {s}"));
            }
        }
        layers.push(d.to_string());
    }
    let mut name = r.name();
    if arch != "amd64" {
        name = format!("{name}#{arch}");
    }
    let rec =
        json!({ "name": name, "manifest_digest": mdigest, "config": config, "layers": layers });
    crate::put_image(store, &rec)?;
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn challenges() {
        let c =
            r#"Bearer realm="https://a/token",service="reg istry",scope="repository:x:pull,push""#;
        let p = params(c);
        assert_eq!(p[0], ("realm".into(), "https://a/token".into()));
        assert_eq!(p[2], ("scope".into(), "repository:x:pull,push".into()));
        assert!(params("Basic").is_empty());
        assert!(is_local("localhost:5000") && is_local("127.0.0.1:5000") && !is_local("ghcr.io"));
    }

    #[test]
    fn parse_refs() {
        let p = ImageRef::parse;
        assert_eq!(
            p("alpine"),
            ImageRef {
                registry: "registry-1.docker.io".into(),
                repo: "library/alpine".into(),
                reference: "latest".into()
            }
        );
        assert_eq!(p("alpine:3.20").name(), "alpine:3.20");
        assert_eq!(p("bitnami/redis:7").repo, "bitnami/redis");
        let g = p("ghcr.io/owner/img:v1");
        assert_eq!(
            (g.registry.as_str(), g.repo.as_str(), g.reference.as_str()),
            ("ghcr.io", "owner/img", "v1")
        );
        let l = p("localhost:5000/x");
        assert_eq!(
            (l.registry.as_str(), l.repo.as_str(), l.reference.as_str()),
            ("localhost:5000", "x", "latest")
        );
        assert_eq!(p("alpine@sha256:abc").reference, "sha256:abc");
    }
}
