//! Image endpoints: list/inspect/history/tag/delete over the engine-vfs image records
//! (`images/<name>.json`, one per tag; tags of one image share `manifest_digest`).
use crate::api::{Resp::*, *};
use crate::http::*;
use crate::state::*;
use engine_vfs::registry::ImageRef;
use serde_json::{Value, json};
use std::io;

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
    if last {
        out.push(json!({"Deleted": id}));
        d.event("image", "delete", &id, json!({"name": id}));
    }
    Ok(Json(200, Value::Array(out)))
}

/// Shell-style `*` / `?` match (docker `reference` filter).
pub fn glob(p: &str, s: &str) -> bool {
    match (p.as_bytes().first(), s.as_bytes().first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
        (Some(a), Some(b)) if *a == b'?' || a == b => glob(&p[1..], &s[1..]),
        _ => false,
    }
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
