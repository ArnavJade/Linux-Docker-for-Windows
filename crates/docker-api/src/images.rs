//! Image endpoints: list/inspect/history/tag/delete over the engine-vfs image records
//! (`images/<name>.json`, one per tag; tags of one image share `manifest_digest`).
use crate::api::{Resp::*, *};
use crate::http::*;
use crate::state::*;
use engine_vfs::creds::Auth;
use engine_vfs::registry::ImageRef;
use serde_json::{Value, json};
use std::io::{self, Write};

/// Image id = the manifest digest (docker uses the config digest).
// shortcut: the config digest is not stored in the record; ids differ from docker's.
pub fn rec_id(rec: &Value) -> &str {
    rec["manifest_digest"].as_str().unwrap_or("")
}

/// A record by tag/name, or by (short) id with or without `sha256:`.
pub fn find_image(d: &Daemon, key: &str) -> Option<Value> {
    if let Ok(r) = engine_vfs::load_image(&d.store, key) {
        return Some(r);
    }
    // an id
    if let Some(plain) = key.strip_suffix("#arm64") {
        return find_image(d, plain).filter(|r| r["config"]["architecture"] == "arm64");
    }
    let k = key.strip_prefix("sha256:").unwrap_or(key);
    if k.len() < 3 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let all = engine_vfs::image_records(&d.store).ok()?;
    let mut m = all.iter().filter(|r| {
        rec_id(r)
            .strip_prefix("sha256:")
            .is_some_and(|h| h.starts_with(k))
    });
    match (m.next(), m.next()) {
        (Some(a), None) => Some(a.clone()),
        (Some(a), Some(b)) if rec_id(a) == rec_id(b) => Some(a.clone()),
        _ => None,
    }
}

/// Image id and tags of the image `rec`, sorted.
fn tags(d: &Daemon, id: &str) -> Vec<String> {
    let mut t: Vec<String> = engine_vfs::image_records(&d.store)
        .unwrap_or_default()
        .iter()
        .filter(|r| rec_id(r) == id)
        .filter_map(|r| r["name"].as_str().map(String::from))
        .filter(|n| !n.starts_with(engine_vfs::PIN))
        .collect();
    t.sort();
    t
}

fn size(d: &Daemon, rec: &Value) -> u64 {
    rec["layers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l.as_str())
        .map(|l| {
            *lock(&d.layer_sizes)
                .entry(l.to_string())
                .or_insert_with(|| engine_vfs::layer_size(&d.store, l))
        })
        .sum()
}

/// "alpine:3.20" -> "alpine@sha256:..." (docker's RepoDigests entry).
fn repo_digest(name: &str, id: &str) -> String {
    let repo = match name.rfind(':') {
        Some(i) if !name[i..].contains('/') => &name[..i],
        _ => name.split('@').next().unwrap_or(name),
    };
    format!("{repo}@{id}")
}

fn created(rec: &Value) -> &str {
    rec["config"]["created"].as_str().unwrap_or("")
}

pub fn summary(d: &Daemon, rec: &Value, tags: &[String]) -> Value {
    let id = rec_id(rec);
    let (sz, n) = (size(d, rec), tags.len());
    let digests: Vec<String> = tags
        .iter()
        .filter(|t| !t.contains('@'))
        .map(|t| repo_digest(t, id))
        .collect();
    json!({"Id": id, "ParentId": "", "RepoTags": if n == 0 { json!(null) } else { json!(tags) },
        "RepoDigests": digests, "Created": unix(created(rec)), "Size": sz, "SharedSize": -1,
        "VirtualSize": sz, "Labels": rec["config"]["config"]["Labels"], "Containers": -1})
}

pub fn list(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let f = req.filters();
    let mut seen: Vec<Value> = Vec::new();
    let mut out = Vec::new();
    for rec in engine_vfs::image_records(&d.store)? {
        if seen.contains(&rec["manifest_digest"]) {
            continue;
        }
        seen.push(rec["manifest_digest"].clone());
        let t = tags(d, rec_id(&rec));
        let by_ref = |p: &str| {
            t.iter().any(|n| {
                glob(p, n)
                    || glob(&format!("{p}:latest"), n)
                    || n.rsplit_once(':').is_some_and(|(r, _)| glob(p, r))
            })
        };
        let labels = &rec["config"]["config"]["Labels"];
        let ok = f
            .get("reference")
            .is_none_or(|v| v.iter().any(|p| by_ref(p)))
            && f.get("label")
                .is_none_or(|v| v.iter().all(|l| has_label(labels, l)))
            && f.get("dangling")
                .is_none_or(|v| v.iter().any(|x| (x == "true") == t.is_empty()))
            && f.get("before").is_none_or(|v| {
                v.iter().all(|b| {
                    find_image(d, b).is_some_and(|o| unix(created(&rec)) < unix(created(&o)))
                })
            })
            && f.get("since").is_none_or(|v| {
                v.iter().all(|b| {
                    find_image(d, b).is_some_and(|o| unix(created(&rec)) > unix(created(&o)))
                })
            });
        if ok {
            out.push(summary(d, &rec, &t));
        }
    }
    Ok(Json(200, Value::Array(out)))
}

pub fn inspect(d: &Daemon, key: &str) -> io::Result<Resp> {
    let Some(rec) = find_image(d, key) else {
        return err(404, format!("No such image: {key}"));
    };
    let cfg = &rec["config"];
    let id = rec_id(&rec);
    let t = tags(d, id);
    let sz = size(d, &rec);
    Ok(Json(
        200,
        json!({"Id": id, "RepoTags": t, "RepoDigests": t.iter().filter(|t| !t.contains('@')).map(|t| repo_digest(t, id)).collect::<Vec<_>>(),
            "Parent": "", "Comment": "", "Created": cfg["created"], "DockerVersion": "", "Author": "",
            "Config": cfg["config"], "ContainerConfig": cfg["config"], "Architecture": cfg["architecture"], "Os": cfg["os"],
            "Size": sz, "VirtualSize": sz, "GraphDriver": {"Name": "winlinux-overlay", "Data": null},
            "RootFS": {"Type": "layers", "Layers": cfg["rootfs"]["diff_ids"]},
            "Metadata": {"LastTagTime": ZERO_TIME}}),
    ))
}

pub fn history(d: &Daemon, key: &str) -> io::Result<Resp> {
    let Some(rec) = find_image(d, key) else {
        return err(404, format!("No such image: {key}"));
    };
    let layers: Vec<u64> = rec["layers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l.as_str())
        .map(|l| engine_vfs::layer_size(&d.store, l))
        .collect();
    let (mut li, mut out) = (0, Vec::new());
    for h in rec["config"]["history"].as_array().into_iter().flatten() {
        let empty = h["empty_layer"].as_bool().unwrap_or(false);
        let sz = if empty {
            0
        } else {
            layers.get(li).copied().unwrap_or(0)
        };
        li += usize::from(!empty);
        out.push(json!({"Id": "<missing>", "Created": unix(h["created"].as_str().unwrap_or("")),
            "CreatedBy": h["created_by"], "Tags": null, "Size": sz, "Comment": h["comment"].as_str().unwrap_or("")}));
    }
    out.reverse();
    if let Some(top) = out.first_mut() {
        top["Id"] = json!(rec_id(&rec));
        top["Tags"] = json!(tags(d, rec_id(&rec)));
    }
    Ok(Json(200, Value::Array(out)))
}

pub fn tag(d: &Daemon, key: &str, req: &Req) -> io::Result<Resp> {
    let Some(rec) = find_image(d, key) else {
        return err(404, format!("No such image: {key}"));
    };
    let repo = req.query.get("repo").map_or("", |s| s.as_str());
    if repo.is_empty() {
        return err(400, "repository name must have at least one component");
    }
    let new = match req.query.get("tag").filter(|t| !t.is_empty()) {
        Some(t) => format!("{repo}:{t}"),
        None => repo.to_string(),
    };
    let name = engine_vfs::tag_image(&d.store, &rec, &new)?;
    d.event("image", "tag", rec_id(&rec), json!({"name": name}));
    Ok(Empty(201))
}

pub fn delete(d: &Daemon, key: &str, req: &Req) -> io::Result<Resp> {
    let Some(rec) = find_image(d, key) else {
        return err(404, format!("No such image: {key}"));
    };
    let id = rec_id(&rec).to_string();
    let t = tags(d, &id);
    let by_id = rec["name"] != ImageRef::parse(key).name().as_str();
    let force = req.flag("force");
    if by_id && t.len() > 1 && !force {
        return err(
            409,
            format!(
                "conflict: unable to delete {} (must be forced) - image is referenced in multiple repositories",
                &id[7..19]
            ),
        );
    }
    // Names to drop: just the given tag if others remain, else every name of the image.
    let names: Vec<String> = if by_id || t.len() == 1 {
        t.clone()
    } else {
        vec![rec["name"].as_str().unwrap_or("").to_string()]
    };
    let last = names.len() == t.len();
    for c in d.list() {
        let using = c.cfg["_ImageName"]
            .as_str()
            .is_some_and(|n| names.iter().any(|x| x == n))
            || (last && c.image_id == id);
        let running = lock(&c.st).status == "running";
        if using && (running || !force) {
            return err(
                409,
                format!(
                    "conflict: unable to delete {} (cannot be forced) - image is being used by {} container {}",
                    &id[7..19],
                    if running { "running" } else { "stopped" },
                    c.cid()
                ),
            );
        }
    }
    let mut out = Vec::new();
    for n in &names {
        engine_vfs::remove_image(&d.store, n)?;
        out.push(json!({"Untagged": n}));
        d.event("image", "untag", &id, json!({"name": n}));
    }
    if last && unpin(d, &id)? {
        out.push(json!({"Deleted": id}));
    }
    Ok(Json(200, Value::Array(out)))
}

/// Deletes the untagged image `id` unless a container was made from it.
fn unpin(d: &Daemon, id: &str) -> io::Result<bool> {
    if d.list().iter().any(|c| c.image_id == id) {
        return Ok(false);
    }
    let pin = format!("{}{id}", engine_vfs::PIN);
    if engine_vfs::load_image(&d.store, &pin).is_ok() {
        engine_vfs::remove_image(&d.store, &pin)?;
    }
    d.event("image", "delete", id, json!({"name": id}));
    Ok(true)
}

/// `docker image prune`: untagged images, with `dangling=false` (`-a`) all unused ones.
pub fn prune(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let f = req.filters();
    let all = f
        .get("dangling")
        .is_some_and(|v| v.iter().any(|x| x == "false" || x == "0"));
    let mut out = Vec::new();
    // what a build leaves behind when the daemon dies during it
    for rec in engine_vfs::image_records(&d.store)? {
        let n = rec["name"].as_str().unwrap_or("");
        let p = d.store.image_record_path(n);
        let age = std::fs::metadata(&p).and_then(|m| m.modified());
        let age = age.ok().and_then(|t| t.elapsed().ok());
        let old = age.is_some_and(|a| a.as_secs() > 24 * 3600);
        if n.starts_with(engine_vfs::PIN) && n.contains('.') && old {
            let _ = engine_vfs::remove_image(&d.store, n);
        }
    }
    let mut seen = std::collections::HashSet::new();
    for rec in engine_vfs::image_records(&d.store)? {
        let id = rec_id(&rec).to_string();
        let t = tags(d, &id);
        let used = d.list().iter().any(|c| c.image_id == id);
        if !seen.insert(id.clone()) || used || !(all || t.is_empty()) {
            continue;
        }
        for n in &t {
            engine_vfs::remove_image(&d.store, n)?;
            out.push(json!({"Untagged": n}));
        }
        unpin(d, &id)?;
        out.push(json!({"Deleted": id}));
    }
    Ok(Json(
        200,
        json!({"ImagesDeleted": out, "SpaceReclaimed": reclaim(d)?}),
    ))
}

/// Deletes the files that only removed images had; bytes freed (0 while anything runs: a
/// later prune gets them).
pub fn reclaim(d: &Daemon) -> io::Result<u64> {
    let f = engine_vfs::gc::collect_blobs(&d.store)?;
    Ok(f.map_or(0, |f| f.bytes))
}

/// `docker save`
pub fn save(d: &Daemon, names: &[&str], conn: &mut Conn) -> io::Result<Resp> {
    let mut recs: Vec<(Value, Vec<String>)> = Vec::new();
    for n in names {
        let Some(rec) = find_image(d, n) else {
            return err(404, format!("No such image: {n}"));
        };
        // an image given by its id is saved without a name, like docker does
        let by_name = rec["name"] == ImageRef::parse(n).name().as_str();
        let tag = rec["name"].as_str().filter(|_| by_name).map(String::from);
        match recs.iter_mut().find(|(r, _)| rec_id(r) == rec_id(&rec)) {
            Some((_, t)) => t.extend(tag),
            None => recs.push((rec, tag.into_iter().collect())),
        }
    }
    stream_head(conn.as_mut(), 200, "application/x-tar")?;
    engine_vfs::pack::save(&d.store, &recs, io::BufWriter::with_capacity(1 << 18, conn))?;
    Ok(Done)
}

/// `docker push`: the tag that is asked for, or all tags of the repository.
pub fn push(d: &Daemon, repo: &str, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let tag = req.query.get("tag").map_or("", |s| s.as_str());
    let want = ImageRef::parse(&format!("{repo}:{tag}"));
    let mut recs = engine_vfs::image_records(&d.store)?;
    recs.retain(|r| {
        let n = ImageRef::parse(r["name"].as_str().unwrap_or(""));
        n.registry == want.registry && n.repo == want.repo && (tag.is_empty() || n.reference == tag)
    });
    if recs.is_empty() {
        return err(
            404,
            format!("An image does not exist locally with the tag: {repo}"),
        );
    }
    stream_head(conn.as_mut(), 200, "application/json")?;
    let mut line = |v: Value| writeln!(conn, "{v}");
    line(json!({"status": format!("The push refers to repository [{repo}]")}))?;
    for rec in recs {
        let name = rec["name"].as_str().unwrap_or("");
        let auth = req.headers.get("x-registry-auth");
        let auth = auth.map_or(Auth::Anonymous, |h| Auth::from_header(h));
        let mut log = |id: &str, m: &str| {
            let _ = line(json!({"status": m, "id": id, "progressDetail": {}}));
        };
        match engine_vfs::registry::push(&d.store, &rec, name, |_| auth, &mut log) {
            Ok((digest, size)) => {
                let tag = ImageRef::parse(name).reference;
                line(json!({"status": format!("{tag}: digest: {digest} size: {size}")}))?;
                line(json!({"aux": {"Tag": tag, "Digest": digest, "Size": size}}))?;
                d.event("image", "push", name, json!({"name": name}));
            }
            Err(e) => {
                let e = e.to_string();
                line(json!({"errorDetail": {"message": e}, "error": e}))?;
                break;
            }
        }
    }
    Ok(Done)
}

/// `docker load`
pub fn load(d: &Daemon, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let Some(f) = &req.spool else {
        return err(400, "no image archive");
    };
    let recs = match engine_vfs::pack::load(&d.store, f.open()?) {
        Ok(r) => r,
        Err(e) => return err(500, e.to_string()),
    };
    stream_head(conn.as_mut(), 200, "application/json")?;
    for r in recs {
        let name = r["name"].as_str().unwrap_or("");
        let s = match name.strip_prefix(engine_vfs::PIN) {
            Some(id) => format!("Loaded image ID: {id}\n"),
            None => format!("Loaded image: {name}\n"),
        };
        d.event("image", "load", rec_id(&r), json!({"name": name}));
        writeln!(conn, "{}", json!({"stream": s}))?;
    }
    Ok(Done)
}

/// Shell-style match with `*`, `?`, `[a-z]`, `[^a]` and `\` (Go's path.Match).
pub fn glob(p: &str, s: &str) -> bool {
    matches(p, s, false)
}

/// The same for a path, as BuildKit has it: `*` and `?` stay within a name, `**` does not,
/// and `**/` may be nothing.
pub fn path_glob(p: &str, s: &str) -> bool {
    matches(p, s, true)
}

fn matches(p: &str, s: &str, path: bool) -> bool {
    /// `c` against the class behind `[`; and the pattern behind it.
    fn class(p: &[char], c: char) -> Option<(bool, &[char])> {
        let (not, mut p) = match p {
            ['^', r @ ..] => (true, r),
            _ => (false, p),
        };
        let (mut hit, mut first) = (false, true);
        loop {
            let (lo, r) = match p {
                [']', r @ ..] if !first => return Some((hit != not, r)),
                ['\\', a, r @ ..] | [a, r @ ..] => (*a, r),
                [] => return None,
            };
            let (hi, r) = match r {
                ['-', '\\', b, r @ ..] => (*b, r),
                ['-', b, r @ ..] if *b != ']' => (*b, r),
                _ => (lo, r),
            };
            hit |= (lo..=hi).contains(&c);
            (p, first) = (r, false);
        }
    }
    fn go(p: &[char], s: &[char], path: bool) -> bool {
        let go = |p: &[char], s: &[char]| go(p, s, path);
        let name = |c: &char| !path || *c != '/';
        match (p, s) {
            ([], []) => true,
            (['*', '*', '/', r @ ..], _) if path => {
                go(r, s) || (0..s.len()).any(|k| s[k] == '/' && go(r, &s[k + 1..]))
            }
            (['*', '*', r @ ..], _) if path => (0..=s.len()).any(|k| go(r, &s[k..])),
            (['*', r @ ..], _) => go(r, s) || s.first().is_some_and(name) && go(p, &s[1..]),
            (['?', r @ ..], [c, t @ ..]) if name(c) => go(r, t),
            (['[', r @ ..], [c, t @ ..]) => class(r, *c).is_some_and(|(hit, r)| hit && go(r, t)),
            (['\\', a, r @ ..] | [a, r @ ..], [c, t @ ..]) => a == c && go(r, t),
            _ => false,
        }
    }
    let chars = |s: &str| s.chars().collect::<Vec<_>>();
    go(&chars(p), &chars(s), path)
}

/// `k` or `k=v` against a Labels object.
pub fn has_label(labels: &Value, f: &str) -> bool {
    match f.split_once('=') {
        Some((k, v)) => labels[k].as_str() == Some(v),
        None => !labels[f].is_null(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn globs_and_labels() {
        assert!(glob("wl*/x:?", "wltest/x:1") && !glob("a*", "ba") && glob("*", ""));
        assert!(glob("[a-c]?.t*", "bé.txt") && !glob("[^a-c]*", "b") && glob("\\*", "*"));
        assert!(!glob("[a", "a") && !glob("\\*", "x"));
        for (p, yes, no) in [
            ("a/*", "a/b", "a/b/c"),
            ("a?b", "axb", "a/b"),
            ("**/x", "x", "ax"),
            ("**/x", "a/b/x", "a/b/x/y"),
            ("a/**/x", "a/x", "a/bx"),
            ("a/**", "a/b/c", "a"),
            ("**.md", "a/b.md", "a/b.mdx"),
        ] {
            assert!(path_glob(p, yes) && !path_glob(p, no), "{p}");
        }
        let l = json!({"a": "b"});
        assert!(
            has_label(&l, "a")
                && has_label(&l, "a=b")
                && !has_label(&l, "a=c")
                && !has_label(&l, "z")
        );
        assert_eq!(repo_digest("alpine:3.20", "sha256:1"), "alpine@sha256:1");
        assert_eq!(
            repo_digest("localhost:5000/x:2", "sha256:1"),
            "localhost:5000/x@sha256:1"
        );
    }
}
