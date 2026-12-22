//! Registry credentials: from the Docker CLI's config file and its credential helpers, or
//! from the auth headers of the Docker API. Never printed (`Debug` hides them).
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Clone, Default, PartialEq, Eq)]
pub enum Auth {
    #[default]
    Anonymous,
    Basic(String, String),
    /// An OAuth refresh token (`docker login` at Azure and others).
    Identity(String),
    /// Goes to the registry as it is.
    Bearer(String),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Auth::Anonymous => "Anonymous",
            Auth::Basic(..) => "Basic(..)",
            Auth::Identity(_) => "Identity(..)",
            Auth::Bearer(_) => "Bearer(..)",
        })
    }
}

impl Auth {
    /// Docker's AuthConfig: an entry of `auths`, or the decoded `X-Registry-Auth`.
    pub fn from_json(v: &Value) -> Auth {
        let s = |k: &str| v[k].as_str().filter(|s| !s.is_empty());
        if let Some(t) = s("registrytoken") {
            return Auth::Bearer(t.into());
        }
        if let Some(t) = s("identitytoken") {
            return Auth::Identity(t.into());
        }
        if let (Some(u), Some(p)) = (s("username"), s("password")) {
            return Auth::Basic(u.into(), p.into());
        }
        let pair = s("auth").and_then(unbase64);
        let pair = pair.and_then(|b| String::from_utf8(b).ok());
        match pair.as_deref().and_then(|p| p.split_once(':')) {
            Some((u, p)) => Auth::Basic(u.into(), p.trim_end_matches('\0').into()),
            None => Auth::Anonymous,
        }
    }

    /// The `X-Registry-Auth` header.
    pub fn from_header(h: &str) -> Auth {
        let v = unbase64(h).and_then(|b| serde_json::from_slice(&b).ok());
        v.map_or(Auth::Anonymous, |v: Value| Auth::from_json(&v))
    }

    /// What `docker login` stored for `registry` (`ImageRef::registry`) in
    /// `%DOCKER_CONFIG%` or `%USERPROFILE%\.docker`.
    pub fn stored(registry: &str) -> Auth {
        let dir = std::env::var_os("DOCKER_CONFIG")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                Some(std::path::Path::new(&std::env::var_os("USERPROFILE")?).join(".docker"))
            });
        let cfg = dir.and_then(|d| std::fs::read(d.join("config.json")).ok());
        let cfg = cfg.and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        cfg.map_or(Auth::Anonymous, |c| {
            Auth::from_config(&c, registry, &helper)
        })
    }

    /// `ask` = (helper name, server) -> its answer.
    fn from_config(cfg: &Value, registry: &str, ask: &dyn Fn(&str, &str) -> Option<Value>) -> Auth {
        let host = host_of(registry);
        // `docker login` stores Docker Hub under this name
        let server = match host {
            HUB => "https://index.docker.io/v1/",
            h => h,
        };
        let of = |k: &str| {
            let mut m = cfg[k].as_object().into_iter().flatten();
            m.find(|(k, _)| host_of(k) == host).map(|(_, v)| v)
        };
        let name = of("credHelpers").unwrap_or(&cfg["credsStore"]);
        if let Some(v) = name
            .as_str()
            .filter(|n| !n.is_empty())
            .and_then(|n| ask(n, server))
        {
            return match (v["Username"].as_str(), v["Secret"].as_str()) {
                (Some("<token>"), Some(s)) => Auth::Identity(s.into()),
                (Some(u), Some(s)) => Auth::Basic(u.into(), s.into()),
                _ => Auth::Anonymous,
            };
        }
        of("auths").map_or(Auth::Anonymous, Auth::from_json)
    }
}

const HUB: &str = "docker.io";

/// "https://index.docker.io/v1/", "docker.io", "registry-1.docker.io" -> "docker.io".
pub fn host_of(s: &str) -> &str {
    let s = s.split_once("://").map_or(s, |(_, r)| r);
    match s.split('/').next().unwrap_or(s) {
        "index.docker.io" | "registry-1.docker.io" => HUB,
        h => h,
    }
}

/// `docker-credential-NAME get`; None without an entry or a helper.
fn helper(name: &str, server: &str) -> Option<Value> {
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return None; // from a file: never a path
    }
    let mut c = Command::new(format!("docker-credential-{name}"))
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let _ = c.stdin.take()?.write_all(server.as_bytes());
    let out = c.wait_with_output().ok()?;
    let v = out.status.success().then_some(out.stdout)?;
    serde_json::from_slice(&v).ok()
}

pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |n, &x| n << 8 | x as u32) << (8 * (3 - c.len()));
        for i in 0..4 {
            s.push(if i <= c.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

/// Standard and URL alphabet, with or without padding.
pub fn unbase64(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut n, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.trim().trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        n = n << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn base64_both_ways() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(raw.as_bytes()), enc);
            assert_eq!(unbase64(enc).unwrap(), raw.as_bytes());
        }
        assert_eq!(unbase64("-_8").unwrap(), [0xfb, 0xff]);
        assert!(unbase64("a b").is_none());
    }

    #[test]
    fn credentials_by_registry() {
        let cfg = json!({
            "auths": {
                "https://index.docker.io/v1/": {"auth": base64(b"me:pa:ss")},
                "ghcr.io": {"identitytoken": "tok"},
                "helped.example": {"auth": base64(b"old:old")},
            },
            "credHelpers": {"helped.example": "h"},
        });
        let ask = |n: &str, s: &str| {
            assert_eq!((n, s), ("h", "helped.example"));
            Some(json!({"Username": "u", "Secret": "s"}))
        };
        let get = |r| Auth::from_config(&cfg, r, &ask);
        let basic = |u: &str, p: &str| Auth::Basic(u.into(), p.into());
        assert!(get("registry-1.docker.io") == basic("me", "pa:ss"));
        assert!(get("ghcr.io") == Auth::Identity("tok".into()));
        assert!(get("helped.example") == basic("u", "s"));
        assert!(get("evil.example") == Auth::Anonymous);
        // the store has nothing: the file's entry counts
        let cfg =
            json!({"credsStore": "x", "auths": {"r:5000": {"username": "a", "password": "b"}}});
        assert!(Auth::from_config(&cfg, "r:5000", &|_, _| None) == basic("a", "b"));
        assert!(helper("..\\evil", "x").is_none());
        let h = base64(br#"{"username":"a","password":"b"}"#);
        assert!(Auth::from_header(&h) == basic("a", "b"));
        assert_eq!(format!("{:?}", basic("a", "b")), "Basic(..)");
    }
}
