//! Networks (bookkeeping only for now) and named volumes (`<store>/volumes/<name>/_data`).
use crate::api::{Resp, Resp::*, err};
use crate::http::*;
use crate::images::has_label;
use crate::state::*;
use engine_vfs::store::{hex, sha256_bytes};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------- networks

/// Network records (docker `NetworkResource` plus `Subnet`, `Gateway`).
pub struct Nets {
    pub list: Vec<Value>,
    file: PathBuf,
}

fn net_id(name: &str) -> String {
    hex(&sha256_bytes(format!("winlinux-net-{name}").as_bytes()))
}

impl Nets {
    pub fn load(dir: &Path) -> Nets {
        let file = dir.join("networks.json");
        let mut list: Vec<Value> = fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        for (name, subnet, gw) in [
            ("bridge", "172.17.0.0/16", "172.17.0.1"),
            ("host", "", ""),
            ("none", "", ""),
        ] {
            if !list.iter().any(|n| n["Name"] == name) {
                list.push(json!({"Name": name, "Id": net_id(name), "Created": now(),
                    "Driver": if name == "bridge" { "bridge" } else { name }, "Labels": {}, "Options": {},
                    "Internal": false, "Attachable": false, "EnableIPv6": false, "Builtin": true,
                    "Subnet": subnet, "Gateway": gw}));
            }
        }
        Nets { list, file }
    }

    fn save(&self) {
        let _ = fs::write(&self.file, Value::Array(self.list.clone()).to_string());
    }

    /// By exact name, full id or unique id prefix.
    fn find(&self, key: &str) -> Option<usize> {
        self.list
            .iter()
            .position(|n| n["Name"] == key || n["Id"] == key)
            .or_else(|| {
                let mut m = self.list.iter().enumerate().filter(|(_, n)| {
                    !key.is_empty() && n["Id"].as_str().is_some_and(|i| i.starts_with(key))
                });
                match (m.next(), m.next()) {
                    (Some((i, _)), None) => Some(i),
                    _ => None,
                }
            })
    }
}

/// "172.18.0.0/16" -> (base as u32, prefix).
fn parse_cidr(s: &str) -> Option<(u32, u32)> {
    let (ip, p) = s.split_once('/')?;
    let o: Vec<u32> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
    let p: u32 = p.parse().ok().filter(|p| *p <= 30)?;
    (o.len() == 4 && o.iter().all(|x| *x < 256))
        .then(|| (o[0] << 24 | o[1] << 16 | o[2] << 8 | o[3], p))
}

fn ip_str(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255)
}

fn overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    let p = a.1.min(b.1);
    (a.0 >> (32 - p)) == (b.0 >> (32 - p))
}

impl Daemon {
    /// Adds `c` to network `net` (name or id) with a fresh address.
    pub fn connect(
        &self,
        c: &Container,
        net: &str,
        aliases: Vec<String>,
    ) -> Result<(), (u16, String)> {
        let mut ns = lock(&self.nets);
        let Some(i) = ns.find(net) else {
            return Err((404, format!("network {net} not found")));
        };
        let n = &mut ns.list[i];
        let name = n["Name"].as_str().unwrap_or("").to_string();
        // Lowest free host address of the subnet (addresses are reused after removal).
        let used: Vec<String> = self
            .list()
            .iter()
            .filter(|o| o.id != c.id)
            .filter_map(|o| {
                lock(&o.st).nets[&name]["IPAddress"]
                    .as_str()
                    .map(String::from)
            })
            .collect();
        let mut st = lock(&c.st);
        if st.nets[&name].is_object() {
            return Err((
                403,
                format!(
                    "endpoint with name {} already exists in network {name}",
                    c.name()
                ),
            ));
        }
        let (ip, prefix) = match parse_cidr(n["Subnet"].as_str().unwrap_or("")) {
            Some((base, p)) => {
                let host = (2..(1u32 << (32 - p)) - 1)
                    .find(|h| !used.contains(&ip_str(base + h)))
                    .unwrap_or(2);
                (ip_str(base + host), p)
            }
            None => (String::new(), 0),
        };
        let mac = if ip.is_empty() {
            String::new()
        } else {
            let o: Vec<u32> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
            format!("02:42:{:02x}:{:02x}:{:02x}:{:02x}", o[0], o[1], o[2], o[3])
        };
        let mut al = aliases;
        if name != "bridge" && name != "host" && name != "none" {
            al.extend([c.cid().to_string(), c.name()]);
        }
        al.sort();
        al.dedup();
        st.nets[&name] = json!({"IPAMConfig": null, "Links": null, "Aliases": al, "MacAddress": mac,
            "DriverOpts": null, "NetworkID": n["Id"], "EndpointID": hex(&sha256_bytes(format!("{}{name}", c.id).as_bytes())),
            "Gateway": n["Gateway"], "IPAddress": ip, "IPPrefixLen": prefix, "IPv6Gateway": "",
            "GlobalIPv6Address": "", "GlobalIPv6PrefixLen": 0, "DNSNames": al});
        c.save(&st);
        let id = n["Id"].as_str().unwrap_or("").to_string();
        ns.save();
        drop((st, ns));
        self.event(
            "network",
            "connect",
            &id,
            json!({"container": c.id, "name": name, "type": "bridge"}),
        );
        Ok(())
    }

    pub fn disconnect(&self, c: &Container, net: &str) -> Result<(), (u16, String)> {
        let ns = lock(&self.nets);
        let Some(i) = ns.find(net) else {
            return Err((404, format!("network {net} not found")));
        };
        let (name, id) = (
            ns.list[i]["Name"].as_str().unwrap_or("").to_string(),
            ns.list[i]["Id"].as_str().unwrap_or("").to_string(),
        );
        let mut st = lock(&c.st);
        if !st.nets[&name].is_object() {
            return Err((
                403,
                format!("container {} is not connected to network {name}", c.id),
            ));
        }
        if let Some(o) = st.nets.as_object_mut() {
            o.remove(&name);
        }
        c.save(&st);
        drop((st, ns));
        self.event(
            "network",
            "disconnect",
            &id,
            json!({"container": c.id, "name": name, "type": "bridge"}),
        );
        Ok(())
    }

    /// Joins the container to the networks its create request asked for.
    pub fn join_create_networks(&self, c: &Container) -> Result<(), (u16, String)> {
        let mode = c.cfg["HostConfig"]["NetworkMode"].as_str().unwrap_or("");
        let eps = c.cfg["NetworkingConfig"]["EndpointsConfig"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        let mode = match mode {
            "" | "default" => "bridge",
            m => m,
        };
        if mode.starts_with("container:") {
            return Ok(());
        }
        let canon = |n: &str| {
            if n == "default" {
                "bridge".to_string()
            } else {
                n.to_string()
            }
        };
        let mut names = vec![mode.to_string()];
        names.extend(eps.keys().map(|k| canon(k)).filter(|k| k != mode));
        for n in names {
            let al = eps
                .iter()
                .find(|(k, _)| canon(k) == n)
                .map(|(_, e)| strs(&e["Aliases"]))
                .unwrap_or_default();
            self.connect(c, &n, al)?;
        }
        Ok(())
    }

    /// Extra `winlinux run` arguments that wire the container into its networks.
    /// The engine-side bridge is not plugged in yet: containers share the host network
    /// and the address bookkeeping above is informational only.
    pub fn network_run_args(&self, _c: &Container) -> Vec<String> {
        Vec::new()
    }

    /// Ids of the containers attached to network `name`.
    fn net_members(&self, name: &str) -> Vec<Arc<Container>> {
        self.list()
            .into_iter()
            .filter(|c| lock(&c.st).nets[name].is_object())
            .collect()
    }

    fn net_json(&self, n: &Value, verbose: bool) -> Value {
        let name = n["Name"].as_str().unwrap_or("");
        let mut cs = serde_json::Map::new();
        for c in self.net_members(name) {
            let st = lock(&c.st);
            let ep = &st.nets[name];
            let ip = ep["IPAddress"].as_str().unwrap_or("");
            cs.insert(
                c.id.clone(),
                json!({"Name": c.name(), "EndpointID": ep["EndpointID"], "MacAddress": ep["MacAddress"],
                    "IPv4Address": if ip.is_empty() { String::new() } else { format!("{ip}/{}", ep["IPPrefixLen"]) }, "IPv6Address": ""}),
            );
        }
        let cfg = if n["Subnet"].as_str().is_some_and(|s| !s.is_empty()) {
            json!([{"Subnet": n["Subnet"], "Gateway": n["Gateway"]}])
        } else {
            json!([])
        };
        let mut v = json!({"Name": name, "Id": n["Id"], "Created": n["Created"], "Scope": "local", "Driver": n["Driver"],
            "EnableIPv6": false, "IPAM": {"Driver": "default", "Options": null, "Config": cfg}, "Internal": n["Internal"],
            "Attachable": n["Attachable"], "Ingress": false, "ConfigFrom": {"Network": ""}, "ConfigOnly": false,
            "Containers": if verbose || !cs.is_empty() { Value::Object(cs) } else { json!({}) },
            "Options": n["Options"], "Labels": n["Labels"]});
        if n["Builtin"] == true && name == "bridge" {
            v["Options"] = json!({"com.docker.network.bridge.default_bridge": "true", "com.docker.network.bridge.name": "docker0"});
        }
        v
    }
}

use std::sync::Arc;

pub fn net_list(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let f = req.filters();
    let ns = lock(&d.nets).list.clone();
    let out: Vec<Value> = ns
        .iter()
        .filter(|n| {
            let (name, id) = (
                n["Name"].as_str().unwrap_or(""),
                n["Id"].as_str().unwrap_or(""),
            );
            f.get("name")
                .is_none_or(|v| v.iter().any(|x| name.contains(x.as_str())))
                && f.get("id")
                    .is_none_or(|v| v.iter().any(|x| id.starts_with(x.as_str())))
                && f.get("driver")
                    .is_none_or(|v| v.iter().any(|x| n["Driver"] == x.as_str()))
                && f.get("scope")
                    .is_none_or(|v| v.iter().any(|x| x == "local"))
                && f.get("type")
                    .is_none_or(|v| v.iter().any(|x| (x == "builtin") == (n["Builtin"] == true)))
                && f.get("label")
                    .is_none_or(|v| v.iter().all(|l| has_label(&n["Labels"], l)))
        })
        .map(|n| d.net_json(n, false))
        .collect();
    Ok(Json(200, Value::Array(out)))
}

pub fn net_inspect(d: &Daemon, key: &str, req: &Req) -> io::Result<Resp> {
    let ns = lock(&d.nets);
    match ns.find(key) {
        Some(i) => Ok(Json(200, d.net_json(&ns.list[i], req.flag("verbose")))),
        None => err(404, format!("network {key} not found")),
    }
}

pub fn net_create(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let Ok(b) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    let name = b["Name"].as_str().unwrap_or("").to_string();
    if name.is_empty() {
        return err(400, "network name is empty");
    }
    let mut ns = lock(&d.nets);
    if ns.find(&name).is_some() {
        return err(409, format!("network with name {name} already exists"));
    }
    let cfg = &b["IPAM"]["Config"][0];
    let used: Vec<(u32, u32)> = ns
        .list
        .iter()
        .filter_map(|n| parse_cidr(n["Subnet"].as_str().unwrap_or("")))
        .collect();
    let (base, p) = match cfg["Subnet"].as_str().and_then(parse_cidr) {
        Some(s) if used.iter().any(|u| overlap(*u, s)) => {
            return err(403, "Pool overlaps with other one on this address space");
        }
        Some(s) => s,
        None => {
            // shortcut: 172.N.0.0/16 for N = 18.. (docker's pool also continues into 192.168/16).
            let Some(n) = (18..=255u32)
                .find(|n| !used.iter().any(|u| overlap(*u, (172 << 24 | n << 16, 16))))
            else {
                return err(
                    500,
                    "could not find an available, non-overlapping IPv4 address pool",
                );
            };
            (172 << 24 | n << 16, 16)
        }
    };
    let gw = cfg["Gateway"]
        .as_str()
        .map_or_else(|| ip_str(base + 1), String::from);
    let id = hex(&sha256_bytes(format!("{name}-{}", now()).as_bytes()));
    ns.list.push(json!({"Name": name, "Id": id, "Created": now(), "Driver": b["Driver"].as_str().unwrap_or("bridge"),
        "Labels": if b["Labels"].is_object() { &b["Labels"] } else { &Value::Null }, "Options": b["Options"],
        "Internal": b["Internal"].as_bool().unwrap_or(false), "Attachable": b["Attachable"].as_bool().unwrap_or(false),
        "Subnet": format!("{}/{p}", ip_str(base)), "Gateway": gw}));
    if ns.list.last().is_some_and(|n| n["Labels"].is_null()) {
        let l = ns.list.len() - 1;
        ns.list[l]["Labels"] = json!({});
    }
    ns.save();
    drop(ns);
    d.event(
        "network",
        "create",
        &id,
        json!({"name": name, "type": "bridge"}),
    );
    Ok(Json(201, json!({"Id": id, "Warning": ""})))
}

pub fn net_delete(d: &Daemon, key: &str) -> io::Result<Resp> {
    let mut ns = lock(&d.nets);
    let Some(i) = ns.find(key) else {
        return err(404, format!("network {key} not found"));
    };
    let (name, id) = (
        ns.list[i]["Name"].as_str().unwrap_or("").to_string(),
        ns.list[i]["Id"].as_str().unwrap_or("").to_string(),
    );
    if ns.list[i]["Builtin"] == true {
        return err(
            403,
            format!("{name} is a pre-defined network and cannot be removed"),
        );
    }
    if !d.net_members(&name).is_empty() {
        return err(
            403,
            format!("error while removing network: network {name} id {id} has active endpoints"),
        );
    }
    ns.list.remove(i);
    ns.save();
    drop(ns);
    d.event(
        "network",
        "destroy",
        &id,
        json!({"name": name, "type": "bridge"}),
    );
    Ok(Empty(204))
}

pub fn net_prune(d: &Daemon) -> io::Result<Resp> {
    let names: Vec<String> = lock(&d.nets)
        .list
        .iter()
        .filter(|n| n["Builtin"] != true)
        .filter_map(|n| n["Name"].as_str().map(String::from))
        .filter(|n| d.net_members(n).is_empty())
        .collect();
    for n in &names {
        let _ = net_delete(d, n);
    }
    Ok(Json(200, json!({"NetworksDeleted": names})))
}

/// POST /networks/{id}/connect|disconnect.
pub fn net_attach(d: &Daemon, key: &str, connect: bool, req: &Req) -> io::Result<Resp> {
    let Ok(b) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    let ck = b["Container"].as_str().unwrap_or("");
    let Ok(c) = d.find(ck) else {
        return err(404, format!("No such container: {ck}"));
    };
    let r = if connect {
        d.connect(&c, key, strs(&b["EndpointConfig"]["Aliases"]))
    } else {
        d.disconnect(&c, key)
    };
    match r {
        Ok(()) => Ok(Empty(200)),
        Err((s, m)) => err(s, m),
    }
}

// ----------------------------------------------------------------- volumes

fn valid_vol_name(n: &str) -> bool {
    n.len() > 1
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

impl Daemon {
    fn vol_dir(&self, name: &str) -> PathBuf {
        self.store.root.join("volumes").join(name)
    }

    /// Creates volume `name` if missing; returns its record.
    fn vol_ensure(
        &self,
        name: &str,
        labels: &Value,
        driver_opts: &Value,
    ) -> io::Result<(Value, bool)> {
        let dir = self.vol_dir(name);
        let meta = dir.join("meta.json");
        if let Some(v) = fs::read(&meta)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        {
            return Ok((v, false));
        }
        fs::create_dir_all(dir.join("_data"))?;
        let v = json!({"CreatedAt": now(), "Driver": "local", "Labels": if labels.is_object() { labels.clone() } else { json!({}) },
            "Mountpoint": dir.join("_data").to_string_lossy(), "Name": name,
            "Options": if driver_opts.is_object() { driver_opts.clone() } else { Value::Null }, "Scope": "local"});
        fs::write(&meta, v.to_string())?;
        self.event("volume", "create", name, json!({"driver": "local"}));
        Ok((v, true))
    }

    fn vol_list(&self) -> Vec<Value> {
        let mut out: Vec<Value> = fs::read_dir(self.store.root.join("volumes"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                serde_json::from_slice(&fs::read(e.path().join("meta.json")).ok()?).ok()
            })
            .collect();
        out.sort_by(|a, b| a["Name"].as_str().cmp(&b["Name"].as_str()));
        out
    }

    fn vol_users(&self, name: &str) -> Vec<String> {
        self.list()
            .iter()
            .filter(|c| {
                self.mount_specs(&c.cfg, c.id.as_str(), false)
                    .is_ok_and(|m| m.iter().any(|m| m.typ == "volume" && m.name == name))
            })
            .map(|c| c.id.clone())
            .collect()
    }

    /// `-v` specs for `winlinux run` (named volumes resolved to their host directories).
    pub fn volume_args(&self, cid: &str, cfg: &Value) -> Result<Vec<String>, String> {
        Ok(self
            .mount_specs(cfg, cid, true)?
            .into_iter()
            .map(|m| format!("{}:{}{}", m.source, m.target, if m.ro { ":ro" } else { "" }))
            .collect())
    }

    /// Binds and Mounts of a container config as (type, volume name, host path, target).
    pub fn mount_specs(
        &self,
        cfg: &Value,
        cid: &str,
        create: bool,
    ) -> Result<Vec<MountSpec>, String> {
        let hc = &cfg["HostConfig"];
        let mut out = Vec::new();
        let vol = |name: &str| -> Result<String, String> {
            let dir = self.vol_dir(name).join("_data");
            if create {
                self.vol_ensure(name, &json!({}), &Value::Null)
                    .map_err(|e| format!("volume {name}: {e}"))?;
            }
            Ok(dir.to_string_lossy().into_owned())
        };
        for b in strs(&hc["Binds"]) {
            let parts: Vec<&str> = b.split(':').collect();
            // "C:\dir:/target" starts with a drive letter, not a volume name.
            let drive = parts[0].len() == 1 && parts.len() > 2;
            let (src, rest) = if drive {
                (format!("{}:{}", parts[0], parts[1]), &parts[2..])
            } else {
                (parts[0].to_string(), &parts[1..])
            };
            let Some(target) = rest.first().filter(|t| t.starts_with('/')) else {
                return Err(format!(
                    "invalid mount config for type \"bind\": invalid volume specification: '{b}'"
                ));
            };
            let ro = rest.get(1).is_some_and(|m| m.split(',').any(|o| o == "ro"));
            if !drive && valid_vol_name(&src) {
                out.push(MountSpec {
                    typ: "volume",
                    source: vol(&src)?,
                    name: src,
                    target: target.to_string(),
                    ro,
                });
            } else {
                out.push(MountSpec {
                    typ: "bind",
                    name: String::new(),
                    source: src,
                    target: target.to_string(),
                    ro,
                });
            }
        }
        for m in hc["Mounts"].as_array().into_iter().flatten() {
            let (src, target) = (
                m["Source"].as_str().unwrap_or(""),
                m["Target"].as_str().unwrap_or(""),
            );
            let ro = m["ReadOnly"].as_bool().unwrap_or(false);
            match m["Type"].as_str() {
                Some("bind") => out.push(MountSpec {
                    typ: "bind",
                    name: String::new(),
                    source: src.into(),
                    target: target.into(),
                    ro,
                }),
                Some("volume") => {
                    // An empty source is an anonymous volume: a stable name from the container.
                    let name = if src.is_empty() {
                        hex(&sha256_bytes(format!("{cid}{target}").as_bytes()))
                    } else {
                        src.to_string()
                    };
                    out.push(MountSpec {
                        typ: "volume",
                        source: vol(&name)?,
                        name,
                        target: target.into(),
                        ro,
                    });
                }
                // shortcut: tmpfs mounts and the image's anonymous `Volumes` are not
                // mounted (the guest sees plain directories); upgrade with an engine tmpfs.
                _ => {}
            }
        }
        Ok(out)
    }
}

pub struct MountSpec {
    pub typ: &'static str,
    pub name: String,
    pub source: String,
    pub target: String,
    pub ro: bool,
}

impl MountSpec {
    pub fn json(&self) -> Value {
        if self.typ == "volume" {
            json!({"Type": "volume", "Name": self.name, "Source": self.source, "Destination": self.target,
                "Driver": "local", "Mode": if self.ro { "ro" } else { "z" }, "RW": !self.ro, "Propagation": ""})
        } else {
            json!({"Type": "bind", "Source": self.source, "Destination": self.target, "Mode": if self.ro { "ro" } else { "" },
                "RW": !self.ro, "Propagation": "rprivate"})
        }
    }
}

pub fn vol_list(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let f = req.filters();
    let out: Vec<Value> = d
        .vol_list()
        .into_iter()
        .filter(|v| {
            let name = v["Name"].as_str().unwrap_or("");
            f.get("name")
                .is_none_or(|x| x.iter().any(|p| name.contains(p.as_str())))
                && f.get("driver")
                    .is_none_or(|x| x.iter().any(|p| p == "local"))
                && f.get("label")
                    .is_none_or(|x| x.iter().all(|l| has_label(&v["Labels"], l)))
                && f.get("dangling").is_none_or(|x| {
                    x.iter()
                        .any(|p| (p == "true" || p == "1") == d.vol_users(name).is_empty())
                })
        })
        .collect();
    Ok(Json(200, json!({"Volumes": out, "Warnings": null})))
}

pub fn vol_create(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let Ok(b) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    let name = match b["Name"].as_str().filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => hex(&sha256_bytes(format!("vol-{}", now()).as_bytes())),
    };
    if !valid_vol_name(&name) {
        return err(
            400,
            format!(
                "\"{name}\" includes invalid characters for a local volume name, only \"[a-zA-Z0-9][a-zA-Z0-9_.-]\" are allowed. If you intended to pass a host directory, use absolute path"
            ),
        );
    }
    let (v, _) = d.vol_ensure(&name, &b["Labels"], &b["DriverOpts"])?;
    Ok(Json(201, v))
}

pub fn vol_inspect(d: &Daemon, name: &str) -> io::Result<Resp> {
    match fs::read(d.vol_dir(name).join("meta.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
    {
        Some(v) if valid_vol_name(name) => Ok(Json(200, v)),
        _ => err(404, format!("get {name}: no such volume")),
    }
}

pub fn vol_delete(d: &Daemon, name: &str, force: bool) -> io::Result<Resp> {
    if !valid_vol_name(name) || !d.vol_dir(name).join("meta.json").exists() {
        return if force {
            Ok(Empty(204))
        } else {
            err(404, format!("get {name}: no such volume"))
        };
    }
    let users = d.vol_users(name);
    if !users.is_empty() && !force {
        return err(
            409,
            format!("remove {name}: volume is in use - [{}]", users.join(", ")),
        );
    }
    fs::remove_dir_all(d.vol_dir(name))?;
    d.event("volume", "destroy", name, json!({"driver": "local"}));
    Ok(Empty(204))
}

pub fn vol_prune(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let all = req
        .filters()
        .get("all")
        .is_some_and(|v| v.iter().any(|x| x == "true" || x == "1"));
    let mut gone = Vec::new();
    for v in d.vol_list() {
        let name = v["Name"].as_str().unwrap_or("").to_string();
        // Like docker >= 1.42, only anonymous (64 hex) volumes unless all=true.
        let anon = name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
        if (all || anon)
            && d.vol_users(&name).is_empty()
            && fs::remove_dir_all(d.vol_dir(&name)).is_ok()
        {
            d.event("volume", "destroy", &name, json!({"driver": "local"}));
            gone.push(name);
        }
    }
    Ok(Json(
        200,
        json!({"VolumesDeleted": gone, "SpaceReclaimed": 0}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cidr() {
        let a = parse_cidr("172.18.0.0/16").unwrap();
        assert_eq!(ip_str(a.0 + 2), "172.18.0.2");
        assert!(overlap(a, parse_cidr("172.18.5.0/24").unwrap()));
        assert!(!overlap(a, parse_cidr("172.19.0.0/16").unwrap()));
        assert!(parse_cidr("172.18.0.0/31").is_none() && parse_cidr("x/16").is_none());
        assert!(valid_vol_name("a_b-1.x") && !valid_vol_name("a/b") && !valid_vol_name("_a"));
    }
}
