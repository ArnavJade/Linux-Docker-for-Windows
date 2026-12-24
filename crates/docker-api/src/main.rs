//! winlinux-dockerd: Docker Engine API (TCP + named pipe) on top of `winlinux run`.
mod api;
mod build;
mod buildkit;
mod dns;
mod dockerfile;
mod events;
mod exec;
mod extra;
mod http;
mod images;
mod logfile;
mod netvol;
mod state;

use crate::http::{Duplex, PipeConn};
use api::Resp;
use serde_json::json;
use state::Daemon;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

fn serve(d: Arc<Daemon>, mut conn: Box<dyn Duplex>) {
    let mut buf = Vec::new();
    loop {
        let mut req = match http::read_req(conn.as_mut(), &mut buf) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {
                let _ = http::respond_json(
                    &mut conn,
                    400,
                    &json!({"message": e.to_string()}),
                    false,
                    false,
                );
                return;
            }
        };
        let keep = !req.header("connection").eq_ignore_ascii_case("close");
        let head = req.method == "HEAD";
        req.pre = std::mem::take(&mut buf);
        let r = match api::route(&d, &mut req, &mut conn) {
            Ok(Resp::Json(s, v)) => http::respond_json(&mut conn, s, &v, head, keep),
            Ok(Resp::Empty(s)) => http::respond(&mut conn, s, "text/plain", b"", head, keep),
            Ok(Resp::Sent) => Ok(()),
            Ok(Resp::Done) | Err(_) => {
                conn.finish();
                return;
            }
        };
        buf = std::mem::take(&mut req.pre);
        if r.is_err() || !keep {
            conn.finish();
            return;
        }
    }
}

#[allow(clippy::missing_safety_doc)]
fn pipe_listener(d: Arc<Daemon>, name: String) {
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Pipes::*;
    let wname: Vec<u16> = format!(r"\\.\pipe\{name}")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut first = true;
    loop {
        let flags = PIPE_ACCESS_DUPLEX
            | FILE_FLAG_OVERLAPPED
            | if first {
                FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                0
            };
        // SAFETY: wname is NUL-terminated and outlives the call; null security attributes
        // = default ACL. The returned handle is owned by the PipeConn made below.
        let h = unsafe {
            CreateNamedPipeW(
                wname.as_ptr(),
                flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                std::ptr::null(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            eprintln!(
                "winlinux-dockerd: cannot create pipe {name}: {}",
                std::io::Error::last_os_error()
            );
            if first {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        first = false;
        let pipe = PipeConn::new(h);
        // SAFETY: h is a valid overlapped pipe handle; `io` waits for completion.
        match pipe.io(|o| unsafe { ConnectNamedPipe(h, o) }) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) => {}
            Err(_) => continue,
        }
        let d = d.clone();
        std::thread::spawn(move || serve(d, Box::new(pipe)));
    }
}

/// Puts the daemon, and so every container it starts, in a kill-on-close job: they stop
/// with it even if it is killed (docker without live-restore). Otherwise they would keep
/// their ports and names while the next daemon reports them as exited.
fn contain_children() -> std::io::Result<()> {
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: plain calls on a job created here; its handle is leaked on purpose, so the
    // job closes when this process ends.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if job.is_null()
            || SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as _,
                size_of_val(&info) as u32,
            ) == 0
            || AssignProcessToJobObject(job, GetCurrentProcess()) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn main() {
    // No TCP unless asked for: containers reach the host's loopback, and whoever can use the
    // API can mount any folder. Their token does not open the pipe.
    let (mut host, mut pipe, mut state) = (None, "winlinux_engine".to_string(), None);
    let mut a = std::env::args().skip(1);
    while let Some(k) = a.next() {
        let v = a.next();
        match (k.as_str(), v) {
            ("--host" | "-H", Some(v)) => {
                host = Some(v.strip_prefix("tcp://").unwrap_or(&v).to_string())
            }
            ("--pipe", Some(v)) => pipe = v,
            ("--state-dir", Some(v)) => state = Some(PathBuf::from(v)),
            _ => {
                eprintln!(
                    "usage: winlinux-dockerd [--host tcp://127.0.0.1:2375] [--pipe NAME|\"\"] [--state-dir DIR]"
                );
                std::process::exit(2);
            }
        }
    }
    if let Err(e) = contain_children() {
        eprintln!("winlinux-dockerd: containers may outlive the daemon: {e}");
    }
    let run = || -> Result<(), String> {
        let store = engine_vfs::Store::open_default().map_err(|e| e.to_string())?;
        let exe = std::env::var_os("WINLINUX_EXE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .unwrap_or_default()
                    .with_file_name("winlinux.exe")
            });
        if !exe.exists() {
            return Err(format!("{} not found (set WINLINUX_EXE)", exe.display()));
        }
        let dir = state.unwrap_or_else(|| store.root.join("dockerd"));
        let d = Daemon::new(store, exe, dir).map_err(|e| e.to_string())?;
        let policy = d.clone();
        let Some(host) = host else {
            if pipe.is_empty() {
                return Err("nothing to listen on: give --host or --pipe".into());
            }
            println!("listening npipe:////./pipe/{pipe}");
            let _ = std::io::stdout().flush();
            std::thread::spawn(move || policy.start_by_policy());
            pipe_listener(d, pipe.clone());
            return Err(format!("cannot serve pipe {pipe}"));
        };
        let l = TcpListener::bind(&host).map_err(|e| format!("{host}: {e}"))?;
        if !pipe.is_empty() {
            let (d, p) = (d.clone(), pipe.clone());
            std::thread::spawn(move || pipe_listener(d, p));
        }
        println!(
            "listening tcp://{}",
            l.local_addr().map_err(|e| e.to_string())?
        );
        let _ = std::io::stdout().flush();
        eprintln!(
            "winlinux-dockerd: warning: any program and container that reaches {host} controls the daemon"
        );
        std::thread::spawn(move || policy.start_by_policy());
        for s in l.incoming().flatten() {
            let d = d.clone();
            std::thread::spawn(move || serve(d, Box::new(s)));
        }
        Ok(())
    };
    if let Err(e) = run() {
        eprintln!("winlinux-dockerd: {e}");
        std::process::exit(1);
    }
}
