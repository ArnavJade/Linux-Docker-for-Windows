//! containerd-shim-winlinux-v1.exe. containerd runs `start` for each container, which leaves a
//! `serve` process behind and prints its address; `delete` cleans up after one that died.
use crate::pb::{Enc, Msg};
use crate::task::{Event, Shim};
use crate::*;
use engine_vfs::store::{hex, sha256_bytes};
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::time::{Duration, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
}

#[derive(Default)]
struct Args {
    namespace: String,
    id: String,
    /// containerd's address; for `serve` the one to listen on.
    address: String,
    /// Where containerd takes events.
    events: String,
    action: String,
}

impl Args {
    /// Go's flags: `-name value` or `-name=value`, then the action.
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
        let mut a = Args {
            events: std::env::var("TTRPC_ADDRESS").unwrap_or_default(),
            ..Args::default()
        };
        while let Some(arg) = args.next() {
            let Some(flag) = arg.strip_prefix('-') else {
                a.action = arg;
                break;
            };
            let flag = flag.trim_start_matches('-');
            let (name, value) = match flag.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (flag, None),
            };
            if ["v", "info", "debug"].contains(&name) {
                if name != "debug" {
                    a.action = name.into();
                }
                continue;
            }
            let value = value.or_else(|| args.next());
            let value = value.ok_or_else(|| format!("-{name} needs a value"))?;
            match name {
                "namespace" => a.namespace = value,
                "id" => a.id = value,
                "address" => a.address = value,
                "publish-binary" | "bundle" => {}
                _ => return Err(format!("unknown flag -{name}")),
            }
        }
        Ok(a)
    }

    /// containerd 2.3 and later also send the parameters as a message (BootstrapParams) and
    /// will drop the flags some day. Older ones send runtime options, so the flags go first.
    fn bootstrap(&mut self, stdin: &[u8]) -> Res<()> {
        if self.id.is_empty() {
            let m = Msg::parse(stdin)?;
            (self.id, self.namespace) = (m.str(1), m.str(2));
            (self.events, self.address) = (m.str(5), m.str(6));
        }
        if self.id.is_empty() || self.namespace.is_empty() {
            return fail(INVALID_ARGUMENT, "no container id and namespace given");
        }
        Ok(())
    }
}

/// Leaves a `serve` process behind; the answer for containerd.
fn start(mut a: Args) -> Res<String> {
    let mut stdin = Vec::new();
    std::io::stdin().read_to_end(&mut stdin)?;
    a.bootstrap(&stdin)?;
    // Names of pipes are for all to see and to take: ours cannot be guessed.
    let seed = format!(
        "{} {} {:?} {}",
        a.namespace,
        a.id,
        SystemTime::now(),
        std::process::id()
    );
    let name = hex(&sha256_bytes(seed.as_bytes()));
    let address = format!(r"\\.\pipe\winlinux-shim-{}", &name[..32]);
    let exe = std::env::current_exe()?;
    // containerd waits for the end of our output: `serve` must not hold it open
    win::keep_std_handles();
    let mut child = Command::new(&exe)
        .args(["-namespace", &a.namespace, "-id", &a.id])
        .args(["-address", &address, "serve"])
        .env("TTRPC_ADDRESS", &a.events)
        // not in the bundle, which containerd could not delete then
        .current_dir(exe.parent().unwrap_or(&exe))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let mut line = String::new();
    if let Some(o) = child.stdout.take() {
        BufReader::new(o).read_line(&mut line)?;
    }
    if line.trim() != "ready" {
        return fail(INTERNAL, format!("the shim did not start: {}", line.trim()));
    }
    // The highest version that containerd takes this way; without the variable it is a later
    // one than all that set it.
    let max = std::env::var("MAX_SHIM_VERSION").ok();
    let version = max.and_then(|v| v.parse().ok()).unwrap_or(3).clamp(2, 3);
    Ok(json!({"version": version, "address": address, "protocol": "ttrpc"}).to_string())
}

enum Log {
    Client(NamedPipeServer),
    Line(String),
}

/// Writes the shim's messages to containerd's log: it is the client of a pipe of ours.
async fn log(mut rx: UnboundedReceiver<Log>) {
    let (mut client, mut waiting) = (None::<NamedPipeServer>, Vec::new());
    while let Some(l) = rx.recv().await {
        match l {
            Log::Client(c) => client = Some(c),
            Log::Line(l) => waiting.push(l),
        }
        if let Some(c) = &mut client {
            for l in waiting.drain(..) {
                let _ = c.write_all(l.as_bytes()).await;
            }
        }
    }
}

fn serve(a: Args) -> std::io::Result<()> {
    let exe = std::env::var_os("WINLINUX_EXE").map(PathBuf::from);
    let exe = exe.map_or_else(
        || std::env::current_exe().map(|e| e.with_file_name("winlinux.exe")),
        Ok,
    )?;
    if !exe.exists() {
        let e = format!("{} not found (set WINLINUX_EXE)", exe.display());
        return Err(std::io::Error::other(e));
    }
    win::contain_children()?;
    let (logs, log_rx) = unbounded_channel();
    let (events, rx) = channel::<Event>();
    let (ns, id, to, out) = (
        a.namespace.clone(),
        a.id.clone(),
        a.events.clone(),
        logs.clone(),
    );
    std::thread::spawn(move || {
        for e in rx {
            if e == task::QUIT {
                std::thread::sleep(Duration::from_millis(200)); // the answer goes out
                std::process::exit(0);
            }
            if let Err(e) = publish(&to, &ns, &e) {
                say(&out, &id, &format!("cannot publish an event: {}", e.1));
            }
        }
    });
    let shim = Shim::new(a.id.clone(), exe, events);
    let (id, errors) = (a.id.clone(), logs.clone());
    let h: Arc<Handler> = Arc::new(move |path: &str, body: &[u8]| {
        shim.handle(path, body).inspect_err(|e| {
            if e.0 != NOT_FOUND {
                say(&errors, &id, &format!("{path}: {}", e.1));
            }
        })
    });
    runtime()?.block_on(async {
        let first = pipe::bind(&a.address)?;
        let name = format!(r"\\.\pipe\containerd-shim-{}-{}-log", a.namespace, a.id);
        tokio::spawn(log(log_rx));
        if let Ok(first) = pipe::bind(&name) {
            tokio::spawn(async move {
                let client = |c| drop(logs.send(Log::Client(c)));
                pipe::accept(first, &name, client).await
            });
        }
        println!("ready");
        std::io::stdout().flush()?;
        let client = |c| drop(tokio::spawn(ttrpc::serve(c, h.clone())));
        pipe::accept(first, &a.address, client).await
    })
}

fn say(log: &UnboundedSender<Log>, id: &str, msg: &str) {
    let _ = log.send(Log::Line(format!("winlinux shim {id}: {msg}\n")));
}

fn publish(to: &str, namespace: &str, (topic, ty, body): &Event) -> Res<()> {
    if to.is_empty() {
        return Ok(());
    }
    let e = Enc::new().time(1, SystemTime::now()).str(2, namespace);
    let e = Enc::new().msg(1, e.str(3, topic).any(4, ty, body));
    let service = "containerd.services.events.ttrpc.v1.Events";
    let mut r = ttrpc::request(to, service, "Forward", &e.0);
    for _ in 0..2 {
        if r.is_err() {
            std::thread::sleep(Duration::from_secs(1)); // containerd may be restarting
            r = ttrpc::request(to, service, "Forward", &e.0);
        }
    }
    r.map(drop)
}

pub fn main() {
    let run = || -> Res<Vec<u8>> {
        let a = Args::parse(std::env::args().skip(1)).or_else(|e| fail(INVALID_ARGUMENT, e))?;
        match a.action.as_str() {
            "start" => start(a).map(String::into_bytes),
            "serve" => {
                if let Err(e) = serve(a) {
                    println!("{e}"); // for `start`
                }
                std::process::exit(1);
            }
            // The container died with its shim (`contain_children`): only containerd wants to
            // know how. DeleteResponse
            "delete" => Ok(Enc::new().num(2, 137).time(3, SystemTime::now()).0),
            "v" => Ok(concat!(
                "containerd-shim-winlinux-v1 ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            )
            .into()),
            // RuntimeInfo
            "info" => {
                let version = Enc::new().str(1, env!("CARGO_PKG_VERSION"));
                Ok(Enc::new()
                    .str(1, "io.containerd.winlinux.v1")
                    .msg(2, version)
                    .0)
            }
            a => fail(
                INVALID_ARGUMENT,
                format!("unknown action {a:?}: containerd runs this program"),
            ),
        }
    };
    match run() {
        Ok(out) => {
            let mut o = std::io::stdout();
            let _ = o.write_all(&out).and_then(|()| o.flush());
        }
        Err(e) => {
            eprintln!("containerd-shim-winlinux-v1: {}", e.1);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        let s = r"-namespace default -address \\.\pipe\c -publish-binary C:\c.exe -id=x -bundle C:\b -debug delete";
        let a = Args::parse(s.split(' ').map(String::from)).unwrap();
        assert_eq!(
            (&*a.namespace, &*a.id, &*a.action),
            ("default", "x", "delete")
        );
        assert_eq!(a.address, r"\\.\pipe\c");
        for bad in ["-id", "-nope 1 start"] {
            assert!(Args::parse(bad.split(' ').map(String::from)).is_err());
        }
    }

    #[test]
    fn bootstrap_message() {
        let m = Enc::new()
            .str(1, "c")
            .str(2, "ns")
            .str(5, "ttrpc")
            .str(6, "grpc")
            .0;
        let mut a = Args::default();
        a.bootstrap(&m).unwrap();
        assert_eq!(
            [&*a.id, &a.namespace, &a.events, &a.address],
            ["c", "ns", "ttrpc", "grpc"]
        );
        assert!(Args::default().bootstrap(b"").is_err());
        // runtime options of an older containerd do not replace the flags
        let (id, namespace) = ("a".to_string(), "b".to_string());
        let mut a = Args {
            id,
            namespace,
            ..Args::default()
        };
        a.bootstrap(b"\xffjunk").unwrap();
        assert_eq!(a.id, "a");
    }
}
