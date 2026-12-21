//! `/events`: an in-memory history (for `since`) plus live subscribers.
use crate::api::{Resp, Resp::*};
use crate::http::*;
use crate::state::*;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct Hub {
    hist: VecDeque<Value>,
    subs: Vec<Sender<Value>>,
}

const HISTORY: usize = 2000;

impl Daemon {
    /// Records an event; `attrs` become `Actor.Attributes`.
    pub fn event(&self, typ: &str, action: &str, id: &str, attrs: Value) {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut ev = json!({"Type": typ, "Action": action, "Actor": {"ID": id, "Attributes": attrs},
            "scope": "local", "time": t.as_secs(), "timeNano": t.as_nanos() as u64});
        if typ == "container" || typ == "image" {
            ev["status"] = json!(action);
            ev["id"] = json!(id);
            if typ == "container" {
                ev["from"] = ev["Actor"]["Attributes"]["image"].clone();
            }
        }
        let mut h = lock(&self.hub);
        h.subs.retain(|s| s.send(ev.clone()).is_ok());
        if h.hist.len() >= HISTORY {
            h.hist.pop_front();
        }
        h.hist.push_back(ev);
    }

    /// A container event with the usual attributes (image, name, labels, + `extra`).
    pub fn cevent(&self, c: &Container, action: &str, extra: Value) {
        let mut a = c.cfg["Labels"].as_object().cloned().unwrap_or_default();
        a.insert("image".into(), json!(c.image));
        a.insert("name".into(), json!(c.name()));
        if let Some(o) = extra.as_object() {
            a.extend(o.clone());
        }
        self.event("container", action, &c.id, Value::Object(a));
    }
}

fn matches(ev: &Value, f: &HashMap<String, Vec<String>>) -> bool {
    let at = &ev["Actor"]["Attributes"];
    let id = ev["Actor"]["ID"].as_str().unwrap_or("");
    let typ = ev["Type"].as_str().unwrap_or("");
    f.iter().all(|(k, vs)| {
        let any = |g: &dyn Fn(&str) -> bool| vs.iter().any(|v| g(v));
        match k.as_str() {
            "type" => any(&|v| v == typ),
            "event" | "status" => any(&|v| {
                ev["Action"]
                    .as_str()
                    .is_some_and(|a| a == v || a.starts_with(&format!("{v}:")))
            }),
            "label" => vs.iter().all(|l| crate::images::has_label(at, l)),
            "container" | "image" | "network" | "volume" if typ != k => false,
            "container" | "network" | "volume" => {
                any(&|v| at["name"].as_str() == Some(v) || (!v.is_empty() && id.starts_with(v)))
            }
            "image" => any(&|v| at["name"].as_str() == Some(v) || id == v),
            _ => true,
        }
    })
}

fn secs(s: Option<&String>) -> Option<f64> {
    s.and_then(|s| s.parse().ok())
}

pub fn stream(d: &Daemon, req: &Req, conn: &mut Box<dyn Duplex>) -> io::Result<Resp> {
    let (since, until) = (secs(req.query.get("since")), secs(req.query.get("until")));
    let f = req.filters();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let ts = |e: &Value| e["timeNano"].as_f64().unwrap_or(0.0) / 1e9;
    let (old, rx) = {
        let mut h = lock(&d.hub);
        let old: Vec<Value> = match since {
            Some(s) => h.hist.iter().filter(|e| ts(e) >= s).cloned().collect(),
            None => Vec::new(),
        };
        let live = until.is_none_or(|u| u > now);
        let rx = live.then(|| {
            let (tx, rx) = channel();
            h.subs.push(tx);
            rx
        });
        (old, rx)
    };
    stream_head(conn.as_mut(), 200, "application/json")?;
    conn.flush()?;
    for e in old
        .iter()
        .filter(|e| until.is_none_or(|u| ts(e) <= u) && matches(e, &f))
    {
        writeln!(conn, "{e}")?;
    }
    let Some(rx) = rx else { return Ok(Done) };
    // A reader thread notices the client leaving; `until` ends the stream too.
    let gone = Arc::new(AtomicBool::new(false));
    let mut rd = conn.dup()?;
    let g = gone.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 256];
        while matches!(rd.read(&mut b), Ok(1..)) {}
        g.store(true, Ordering::SeqCst);
    });
    while !gone.load(Ordering::SeqCst) {
        if until.is_some_and(|u| {
            u <= SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64()
        }) {
            break;
        }
        if let Ok(e) = rx.recv_timeout(Duration::from_millis(500))
            && matches(&e, &f)
        {
            writeln!(conn, "{e}")?;
            conn.flush()?;
        }
    }
    Ok(Done)
}
