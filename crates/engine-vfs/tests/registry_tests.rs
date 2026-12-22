//! Pull from a small registry on this machine that wants a login and misbehaves.
use engine_vfs::creds::{Auth, base64};
use engine_vfs::registry::{check_login, pull};
use engine_vfs::store::{Store, hex, sha256_bytes};
use serde_json::json;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

struct Reg {
    at: String,
    /// path -> body
    files: HashMap<String, Vec<u8>>,
    /// "method path range" of every request
    seen: Mutex<Vec<String>>,
}

impl Reg {
    fn start(files: HashMap<String, Vec<u8>>) -> Arc<Reg> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().to_string();
        let seen = Mutex::default();
        let r = Arc::new(Reg { at, files, seen });
        let me = r.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let _ = me.serve(s.unwrap());
            }
        });
        r
    }

    fn serve(&self, mut s: TcpStream) -> std::io::Result<()> {
        let mut r = BufReader::new(s.try_clone()?);
        let mut line = String::new();
        r.read_line(&mut line)?;
        let path = line.split(' ').nth(1).unwrap_or("").to_string();
        let (mut auth, mut range) = (String::new(), 0usize);
        loop {
            let mut h = String::new();
            if r.read_line(&mut h)? <= 2 {
                break;
            }
            let (k, v) = h.trim().split_once(": ").unwrap_or((h.trim(), ""));
            match k.to_ascii_lowercase().as_str() {
                "authorization" => auth = v.into(),
                "range" => {
                    range = v
                        .trim_start_matches("bytes=")
                        .trim_end_matches('-')
                        .parse()
                        .unwrap()
                }
                _ => {}
            }
        }
        let seen = format!("{path} {range}");
        let before = {
            let mut l = self.seen.lock().unwrap();
            l.push(seen.clone());
            l.iter().filter(|x| **x == seen).count() - 1
        };
        let mut say = |status: &str, head: &str, len: usize, body: &[u8]| {
            let h = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {len}\r\n");
            s.write_all(format!("{h}{head}\r\n").as_bytes())?;
            s.write_all(body)
        };
        if path.starts_with("/token") {
            assert!(path.contains("service=my%20reg"), "{path}");
            return if auth == format!("Basic {}", base64(b"me:secret")) {
                say("200 OK", "", 15, br#"{"token":"t-1"}"#)
            } else {
                say("401 Unauthorized", "", 0, b"")
            };
        }
        if auth != "Bearer t-1" {
            let c = format!(
                "WWW-Authenticate: Bearer realm=\"http://{}/token\",service=\"my reg\"\r\n",
                self.at
            );
            return say("401 Unauthorized", &c, 0, b"");
        }
        let Some(b) = self.files.get(&path) else {
            let ok = path == "/v2/";
            return say(if ok { "200 OK" } else { "404 Not Found" }, "", 0, b"");
        };
        if path.contains("/manifests/") && before == 0 {
            return say("429 Too Many Requests", "Retry-After: 1\r\n", 0, b"");
        }
        if b.len() > 10_000 && range == 0 {
            // the connection breaks after a part of a large blob
            return say("200 OK", "", b.len(), &b[..b.len() / 2]);
        }
        let status = if range > 0 {
            "206 Partial Content"
        } else {
            "200 OK"
        };
        say(status, "", b.len() - range, &b[range..])
    }
}

#[test]
fn login_retry_and_resume() {
    let digest = |b: &[u8]| format!("sha256:{}", hex(&sha256_bytes(b)));
    // a layer that does not compress: one file of 100 kB
    let data: Vec<u8> = (0..100_000u32)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect();
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    tar.append_data(&mut h, "data", &data[..]).unwrap();
    let layer = tar.into_inner().unwrap();
    let config = json!({"architecture": "amd64", "os": "linux", "config": {}}).to_string();
    let manifest = json!({
        "schemaVersion": 2,
        "config": {"digest": digest(config.as_bytes())},
        "layers": [{"digest": digest(&layer)}],
    })
    .to_string();
    let blob = |b: &[u8]| format!("/v2/team/app/blobs/{}", digest(b));
    let r = Reg::start(HashMap::from([
        (
            "/v2/team/app/manifests/1".to_string(),
            manifest.into_bytes(),
        ),
        (blob(config.as_bytes()), config.clone().into_bytes()),
        (blob(&layer), layer.clone()),
    ]));
    let dir = std::env::temp_dir().join(format!("winlinux-reg-{}", std::process::id()));
    let store = Store::new(dir.clone()).unwrap();
    let image = format!("{}/team/app:1", r.at);
    let me = |pw: &str| Auth::Basic("me".into(), pw.into());

    let e = pull(&store, &image, |_| Auth::Anonymous, &mut |_| {}).unwrap_err();
    assert!(e.to_string().contains("unauthorized"), "{e}");
    let e = pull(&store, &image, |_| me("wrong"), &mut |_| {}).unwrap_err();
    assert!(!e.to_string().contains("wrong"), "{e}");
    assert!(check_login(&r.at, me("wrong")).is_err());
    check_login(&r.at, me("secret")).unwrap();

    let host = r.at.clone();
    let auth = |reg: &str| {
        assert_eq!(reg, host);
        me("secret")
    };
    let rec = pull(&store, &image, auth, &mut |_| {}).unwrap();
    assert_eq!(rec["layers"][0], digest(&layer));
    let seen = r.seen.lock().unwrap().clone();
    let half = layer.len() / 2;
    assert!(
        seen.contains(&format!("{} {half}", blob(&layer))),
        "{seen:?}"
    );
    let e = pull(
        &store,
        &format!("{}/team/no:1", r.at),
        |_| me("secret"),
        &mut |_| {},
    );
    assert!(e.unwrap_err().to_string().contains("404"));
    let _ = std::fs::remove_dir_all(dir);
}
