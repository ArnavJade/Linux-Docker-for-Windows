//! OCI Distribution v1.1 / Docker Registry v2 image puller (anonymous bearer-token auth).
//! Resolves image indexes to linux/amd64, verifies every manifest/config/layer SHA-256,
//! and extracts layers into the blob store + per-layer redb.
use crate::layer::extract_tar;
use crate::store::{Store, copy_hashing, exists, hex, sha256_bytes};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, BufReader, Read};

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

struct Client {
    agent: ureq::Agent,
    r: ImageRef,
    token: Option<String>,
}

impl Client {
    fn new(r: ImageRef) -> Client {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .build(),
            )
            .user_agent("winlinux/0.1")
            .build()
            .into();
        Client {
            agent,
            r,
            token: None,
        }
    }

    fn get(&mut self, path: &str, accept: &str) -> io::Result<ureq::http::Response<ureq::Body>> {
        let url = format!("https://{}/v2/{}/{}", self.r.registry, self.r.repo, path);
        for _ in 0..2 {
            let mut req = self.agent.get(&url).header("Accept", accept);
            if let Some(t) = &self.token {
                req = req.header("Authorization", format!("Bearer {t}"));
            }
            let resp = req.call().map_err(|e| err(format!("GET {url}: {e}")))?;
            if resp.status() == 401 && self.token.is_none() {
                let chal = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                self.token = Some(self.fetch_token(&chal)?);
                continue;
            }
            if !resp.status().is_success() {
                return Err(err(format!("GET {url}: HTTP {}", resp.status())));
            }
            return Ok(resp);
        }
        Err(err(format!("GET {url}: unauthorized")))
    }

    /// Anonymous token from a `Bearer realm="..",service="..",scope=".."` challenge.
    fn fetch_token(&self, challenge: &str) -> io::Result<String> {
        let params = challenge
            .strip_prefix("Bearer ")
            .ok_or_else(|| err(format!("unsupported auth challenge: {challenge}")))?;
        let mut realm = None;
        let mut query = Vec::new();
        for part in params.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            let v = v.trim_matches('"');
            match k {
                "realm" => realm = Some(v.to_string()),
                "service" => query.push(format!("service={v}")),
                _ => {}
            }
        }
        query.push(format!("scope=repository:{}:pull", self.r.repo));
        let url = format!(
            "{}?{}",
            realm.ok_or_else(|| err("auth challenge without realm"))?,
            query.join("&")
        );
        let mut resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| err(format!("token: {e}")))?;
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
        let mut resp = self.get(path, accept)?;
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
    fn download(&mut self, digest: &str, dst: &std::path::Path) -> io::Result<u64> {
        let resp = self.get(&format!("blobs/{digest}"), "*/*")?;
        let mut f = File::create(dst)?;
        let (h, n) = copy_hashing(&mut resp.into_body().into_reader(), &mut f)?;
        drop(f);
        if format!("sha256:{}", hex(&h)) != digest {
            let _ = fs::remove_file(dst);
            return Err(err(format!("blob digest mismatch: expected {digest}")));
        }
        Ok(n)
    }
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

/// Pulls `image` into the store and writes its record; returns the record.
pub fn pull(store: &Store, image: &str, log: &mut dyn FnMut(&str)) -> io::Result<Value> {
    let r = ImageRef::parse(image);
    let mut c = Client::new(r.clone());
    let (mut manifest, mut mdigest) =
        c.get_json(&format!("manifests/{}", r.reference), ACCEPT, None)?;
    if let Some(list) = manifest["manifests"].as_array() {
        let pick = list
            .iter()
            .find(|m| m["platform"]["os"] == "linux" && m["platform"]["architecture"] == "amd64")
            .ok_or_else(|| err(format!("{image}: no linux/amd64 manifest")))?;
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
    if config["architecture"] != "amd64" || config["os"] != "linux" {
        return Err(err(format!(
            "{image}: image is {}/{}, need linux/amd64",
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
    let rec =
        json!({ "name": r.name(), "manifest_digest": mdigest, "config": config, "layers": layers });
    fs::write(
        store.image_record_path(&r.name()),
        serde_json::to_vec_pretty(&rec)?,
    )?;
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;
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
