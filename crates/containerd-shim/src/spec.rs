//! From an OCI runtime spec (the bundle's config.json) to the arguments of `winlinux run` and
//! `winlinux exec`. On Windows, `ctr` makes a spec for Windows also for our containers: user by
//! name, `windows.resources`, no mounts. Linux specs work too.
use serde_json::Value;

/// Files that `winlinux run` writes itself, unless they are mounted read-only.
const GENERATED: [&str; 3] = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"];

fn strs(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn positive(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n > 0)
}

/// Flags for environment, directory, user and terminal, and the command.
fn process(p: &Value, tty: bool, linux: bool) -> Result<(Vec<String>, Vec<String>), String> {
    let mut a = Vec::new();
    if tty {
        a.push("-t".to_string());
    }
    // one without '=' would take the value of the host's variable
    for e in strs(&p["env"]).filter(|e| e.contains('=')) {
        a.extend(["-e".into(), e.into()]);
    }
    match p["cwd"].as_str().unwrap_or("") {
        "" => {}
        d if d.starts_with(r"C:\") => {} // the default of Windows specs
        d => a.extend(["-w".into(), d.into()]),
    }
    let u = &p["user"];
    match u["username"].as_str().filter(|n| !n.is_empty()) {
        Some(n) => a.extend(["-u".into(), n.into()]),
        None if linux => {
            let id = |k: &str| u[k].as_u64().unwrap_or(0);
            a.extend(["-u".into(), format!("{}:{}", id("uid"), id("gid"))]);
        }
        None => {}
    }
    let argv: Vec<String> = strs(&p["args"]).map(String::from).collect();
    if argv.is_empty() {
        return Err("the spec has no process.args".into());
    }
    Ok((a, argv))
}

fn mount(m: &Value) -> Result<Vec<String>, String> {
    let to = m["destination"].as_str().unwrap_or("");
    let options: Vec<&str> = strs(&m["options"]).collect();
    let below = |d: &str| {
        to.strip_prefix(d)
            .is_some_and(|r| r.is_empty() || r.starts_with('/'))
    };
    let from = m["source"].as_str().unwrap_or("");
    let mut ro = options.contains(&"ro") || options.contains(&"readonly");
    match m["type"].as_str().unwrap_or("") {
        "proc" | "sysfs" | "devpts" | "mqueue" | "cgroup" | "cgroup2" => Ok(vec![]),
        "tmpfs" if ["/dev", "/proc", "/sys"].into_iter().any(below) => Ok(vec![]), // built in
        "tmpfs" => {
            let known = |o: &&&str| **o == "ro" || o.starts_with("size=") || o.starts_with("mode=");
            let o: Vec<_> = options.iter().filter(known).copied().collect();
            Ok(vec!["--tmpfs".into(), format!("{to}:{}", o.join(","))])
        }
        "" | "bind" => {
            // `winlinux run` would create it
            if !std::path::Path::new(from).exists() {
                return Err(format!("mount {to}: {from:?} does not exist"));
            }
            ro |= GENERATED.contains(&to); // the file is the caller's: do not write to it
            let ro = if ro { "ro" } else { "rw" };
            Ok(vec!["-v".into(), format!("{from}:{to}:{ro}")])
        }
        t => Err(format!("mount {to}: type {t} is not supported")),
    }
}

/// `winlinux run` for the container of `spec`.
pub fn run(spec: &Value, tty: bool, cid: &str, image: &str) -> Result<Vec<String>, String> {
    let hooks = spec["hooks"].as_object().into_iter().flatten();
    if let Some((k, _)) = hooks
        .into_iter()
        .find(|h| !matches!(h.1.as_array(), Some(a) if a.is_empty()))
    {
        return Err(format!(
            "OCI hooks are not supported ({k}): they are Linux programs of the host"
        ));
    }
    if spec["root"]["readonly"] == true {
        return Err("a read-only root filesystem is not supported".into());
    }
    let (flags, argv) = process(&spec["process"], tty, spec["linux"].is_object())?;
    let mut a: Vec<String> = ["run", "--keep", "--cid", cid, "--network", "bridge"]
        .map(String::from)
        .into();
    a.extend(flags);
    if let Some(h) = spec["hostname"].as_str().filter(|h| !h.is_empty()) {
        a.extend(["--hostname".into(), h.into()]);
    }
    for m in spec["mounts"].as_array().into_iter().flatten() {
        a.extend(mount(m)?);
    }
    let (l, w) = (&spec["linux"]["resources"], &spec["windows"]["resources"]);
    let memory = &l["memory"]["limit"];
    if let Some(m) = positive(memory).or(positive(&w["memory"]["limit"])) {
        a.extend(["--memory".into(), m.to_string()]);
    }
    let cpu = &l["cpu"];
    let cpus = if let Some(q) = positive(&cpu["quota"]) {
        Some(q as f64 / positive(&cpu["period"]).unwrap_or(100_000) as f64)
    } else if let Some(n) = positive(&w["cpu"]["count"]) {
        Some(n as f64)
    } else {
        // in 1/10000 of the whole machine
        let all = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
        positive(&w["cpu"]["maximum"]).map(|m| m as f64 / 10000.0 * all)
    };
    if let Some(c) = cpus {
        a.extend(["--cpus".into(), c.to_string()]);
    }
    if let Some(p) = positive(&l["pids"]["limit"]) {
        a.extend(["--pids-limit".into(), p.to_string()]);
    }
    a.extend(["--entrypoint".into(), String::new(), image.into()]);
    a.extend(argv);
    Ok(a)
}

/// `winlinux exec` for the process spec `p` in container `cid`.
pub fn exec(p: &Value, tty: bool, linux: bool, cid: &str) -> Result<Vec<String>, String> {
    let (flags, argv) = process(p, tty, linux)?;
    Ok([vec!["exec".into()], flags, vec![cid.into()], argv].concat())
}

/// `consoleSize` as rows, columns.
pub fn console(p: &Value) -> Option<(u16, u16)> {
    let n = |k: &str| {
        p["consoleSize"][k]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
    };
    Some((n("height")?, n("width")?)).filter(|s| s.0 > 0 && s.1 > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(s: &str) -> Vec<String> {
        s.split(' ')
            .map(|a| a.replace('+', " ").replace("''", ""))
            .collect()
    }

    #[test]
    fn windows_spec() {
        // what `ctr run --env A=1 --memory-limit ... alpine` makes on Windows
        let s = json!({"process": {"user": {"uid": 0, "gid": 0, "username": "nobody"},
                "args": ["/bin/echo", "a b"], "env": ["PATH=/bin", "A=1", "SECRET"], "cwd": "/tmp"},
            "root": {"path": ""}, "hooks": {"prestart": []},
            "windows": {"layerFolders": null, "resources": {"memory": {"limit": 67108864}, "cpu": {"count": 2}}}});
        assert_eq!(
            run(&s, false, "c1", "snap-c1").unwrap(),
            args(
                "run --keep --cid c1 --network bridge -e PATH=/bin -e A=1 -w /tmp -u nobody --memory 67108864 --cpus 2 --entrypoint '' snap-c1 /bin/echo a+b"
            )
        );
        let s = json!({"process": {"args": ["sh"], "cwd": "C:\\", "consoleSize": {"height": 24, "width": 80}}, "windows": {}});
        assert_eq!(
            run(&s, true, "c1", "i").unwrap(),
            args("run --keep --cid c1 --network bridge -t --entrypoint '' i sh")
        );
        assert_eq!(console(&s["process"]), Some((24, 80)));
        assert_eq!(console(&json!({})), None);
    }

    #[test]
    fn linux_spec() {
        let dir = std::env::temp_dir().to_string_lossy().into_owned();
        let s = json!({"process": {"user": {"uid": 5, "gid": 6}, "args": ["id"], "cwd": "/"}, "hostname": "h",
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["size=65536k"]},
                {"destination": "/run", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755", "size=64m"]},
                {"destination": "/data", "type": "bind", "source": dir, "options": ["rbind", "ro"]},
                {"destination": "/etc/hosts", "type": "bind", "source": dir, "options": ["rbind", "rw"]}],
            "linux": {"resources": {"memory": {"limit": -1}, "cpu": {"quota": 50000, "period": 100000}, "pids": {"limit": 9}}}});
        let want = format!(
            "run --keep --cid c --network bridge -w / -u 5:6 --hostname h --tmpfs /run:mode=755,size=64m \
             -v {0}:/data:ro -v {0}:/etc/hosts:ro --cpus 0.5 --pids-limit 9 --entrypoint '' i id",
            dir.replace(' ', "+")
        );
        assert_eq!(run(&s, false, "c", "i").unwrap(), args(&want));
        let p = json!({"args": ["ls", "-l"], "env": ["B=2"], "user": {}});
        assert_eq!(
            exec(&p, false, true, "c").unwrap(),
            args("exec -e B=2 -u 0:0 c ls -l")
        );
    }

    #[test]
    fn refused() {
        let with = |k: &str, v: Value| {
            let mut s = json!({"process": {"args": ["sh"]}});
            s[k] = v;
            run(&s, false, "c", "i").unwrap_err()
        };
        assert!(
            with("hooks", json!({"createRuntime": [{"path": "/x"}]})).contains("createRuntime")
        );
        assert!(with("root", json!({"readonly": true})).contains("read-only"));
        assert!(with("process", json!({"commandLine": "cmd"})).contains("process.args"));
        let m = json!([{"destination": "/x", "type": "bind", "source": "C:\\no such dir"}]);
        assert!(with("mounts", m).contains("does not exist"));
        let m = json!([{"destination": "/x", "type": "ext4", "source": "sda1"}]);
        assert!(with("mounts", m).contains("ext4"));
    }
}
