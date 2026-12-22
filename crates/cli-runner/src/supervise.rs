//! The outer half of a sandboxed `run`/`exec` (engine_vfs::sandbox): this process stays
//! outside, starts itself again (same command line) as a confined process of the container,
//! serves that process's requests and passes on its exit status.
use crate::{Limits, claim, create_job, job_name, network_of, new_id, valid_id};
use engine_vfs::broker::{self, Broker};
use engine_vfs::hostfs::{HostMount, parse_volume};
use engine_vfs::sandbox::{self, Launcher, Owned, To};
use engine_vfs::{Store, open_volume};
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::JobObjects::{OpenJobObjectW, TerminateJobObject};
use windows_sys::Win32::System::Threading::*;

/// What of `run`'s options concerns the outside.
pub struct Run {
    pub env: Vec<String>,
    pub volumes: Vec<String>,
    pub host_elf: Option<PathBuf>,
    pub network: Option<String>,
    pub limits: Limits,
    pub keep: bool,
    pub cid: Option<String>,
}

pub fn run(store: &Store, r: Run) -> Result<i32, String> {
    let id = r.cid.unwrap_or_else(new_id);
    if !valid_id(&id) {
        return Err(format!("invalid container id {id}"));
    }
    let err = |e: std::io::Error| e.to_string();
    let owner = claim(store, &id, r.keep)?;
    let dir = store.container_dir(&id);
    let code = (|| {
        sandbox::prepare_store(store).map_err(err)?;
        sandbox::grant(&dir, To::One(&id), false).map_err(err)?;
        let mut mounts = Vec::new();
        let volumes = r.volumes.iter().map(|v| resolve(store, v, &mut mounts));
        let volumes = volumes.collect::<Result<Vec<_>, _>>()?;
        let net = match r
            .network
            .as_deref()
            .and_then(|n| n.strip_prefix("container:"))
        {
            Some(other) => network_of(store, other)?,
            None => None,
        };
        let mut elf = None;
        if let Some(h) = &r.host_elf {
            let to = dir.join("host-elf");
            let to_file = to.join(h.file_name().ok_or("--host-elf: not a file")?);
            std::fs::create_dir_all(&to)
                .and_then(|()| std::fs::copy(h, &to_file))
                .map_err(|e| format!("{}: {e}", h.display()))?;
            elf = Some(to_file.to_string_lossy().into_owned());
        }
        let job = create_job(&id, r.limits).map_err(err)?;
        // a second handle: `job` goes to the launcher, which the broker keeps
        let kill = open_job(&id, JOB_OBJECT_TERMINATE).ok_or("container job")?;
        let dns = engine_syscalls::net::host_dns(); // not visible from inside
        let settings = json!({"volumes": volumes, "net": net, "host_elf": elf, "dns": dns});
        let b = Broker {
            launcher: Launcher::new(&id, job).map_err(err)?,
            mounts,
            settings: settings.to_string(),
            net: engine_syscalls::netlink::wire_ifaces,
        };
        let b = broker::serve(&id, b).map_err(|e| format!("broker: {e}"))?;
        let code = start(store, &b.launcher, &id, &r.env).and_then(wait);
        // SAFETY: a job handle we own; ends what init left behind (docker semantics).
        unsafe { TerminateJobObject(kill.0, 137) };
        code
    })();
    drop(owner); // the unshared lock file would block the delete
    if !r.keep {
        // the processes just killed close their files a moment later
        for _ in 0..50 {
            if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    code
}

pub fn exec(store: &Store, cid: &str, env: &[String]) -> Result<i32, String> {
    let job = Some(cid).filter(|c| valid_id(c));
    let job = job.and_then(|c| open_job(c, JOB_OBJECT_ASSIGN_PROCESS));
    let job = job.ok_or_else(|| format!("container {cid} is not running"))?;
    let l = Launcher::new(cid, job).map_err(|e| e.to_string())?;
    let p = start(store, &l, cid, env)?;
    drop(l); // the job must close with the container's supervisor
    wait(p)
}

const JOB_OBJECT_ASSIGN_PROCESS: u32 = 1; // these are not in windows-sys
const JOB_OBJECT_TERMINATE: u32 = 8;

fn open_job(id: &str, access: u32) -> Option<Owned> {
    // SAFETY: NUL-terminated name; the handle is owned.
    let h = unsafe { OpenJobObjectW(access, 0, job_name(id).as_ptr()) };
    (!h.is_null()).then_some(Owned(h))
}

/// Makes a `-v` spec usable from inside: a volume is opened to containers, a host
/// directory or file is served by the broker. Returns the spec with a resolved path.
fn resolve(store: &Store, spec: &str, mounts: &mut Vec<HostMount>) -> Result<String, String> {
    let err = |e: std::io::Error| format!("{spec}: {e}");
    let v = parse_volume(spec)?;
    if !v.host.exists() {
        std::fs::create_dir_all(&v.host).map_err(err)?;
    }
    let host = std::fs::canonicalize(&v.host).map_err(err)?;
    let at: String = v
        .guest
        .iter()
        .map(|c| format!("/{}", String::from_utf8_lossy(c)))
        .collect();
    let ro = if v.ro { "ro" } else { "rw" };
    let resolved = format!("{}:{at}:{ro}", host.display());
    if open_volume(store, &host).map_err(err)?.is_some() {
        sandbox::grant(&host, To::AllWrite, false).map_err(err)?;
    } else {
        mounts.push(HostMount {
            at: v.guest,
            host,
            ro: v.ro,
        });
    }
    Ok(resolved)
}

/// Starts this program again, with the same arguments, inside the container.
fn start(store: &Store, l: &Launcher, cid: &str, env: &[String]) -> Result<Owned, String> {
    let root = std::path::absolute(&store.root).map_err(|e| e.to_string())?;
    // SAFETY: SetEnvironmentVariableW is thread-safe; nothing here reads the C environment.
    unsafe { std::env::set_var("WINLINUX_ROOT", root) };
    let keep: Vec<&str> = env
        .iter()
        .map(|e| &**e)
        .filter(|e| !e.contains('='))
        .collect();
    let block = sandbox::environment(cid, &keep);
    let std = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|n| {
        // SAFETY: our own standard handles; the child gets them.
        unsafe {
            let h = GetStdHandle(n);
            SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            h
        }
    });
    engine_syscalls::tty::save_console(); // in case the child is killed
    // SAFETY: a handler that only returns a constant.
    unsafe { SetConsoleCtrlHandler(Some(ignore_keys), 1) };
    l.spawn(&arguments(), &block, std, &[])
        .map(|s| s.process)
        .map_err(|e| e.to_string())
}

/// Ctrl-C and Ctrl-Break are for the container, which is on the same console.
unsafe extern "system" fn ignore_keys(ty: u32) -> i32 {
    matches!(ty, CTRL_C_EVENT | CTRL_BREAK_EVENT) as i32
}

/// Our command line after the program name, as it was typed.
fn arguments() -> String {
    // SAFETY: the process's NUL-terminated command line, never freed.
    let all = unsafe {
        let p = windows_sys::Win32::System::Environment::GetCommandLineW();
        let n = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    };
    after_program(&all).to_string()
}

fn after_program(all: &str) -> &str {
    let mut quoted = false;
    let end = all.find(|c| {
        quoted ^= c == '"';
        !quoted && (c == ' ' || c == '\t')
    });
    all[end.unwrap_or(all.len())..].trim_start()
}

fn wait(p: Owned) -> Result<i32, String> {
    let mut code = 0;
    // SAFETY: a process handle we own, and a local out-pointer.
    unsafe {
        WaitForSingleObject(p.0, INFINITE);
        GetExitCodeProcess(p.0, &mut code);
    }
    engine_syscalls::tty::restore_console();
    Ok(code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// What hostile guest code could try with plain Windows calls. The test starts itself
    /// again in a sandbox (`Launcher` runs the current exe) and does the probing there.
    #[test]
    fn confined() {
        if sandbox::active() {
            return probe();
        }
        let base = std::env::temp_dir().join(format!("winlinux-box-{}", std::process::id()));
        for d in ["own", "other", "read"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
            std::fs::write(base.join(d).join("f"), "x").unwrap();
        }
        sandbox::grant(&base.join("own"), To::One("box1"), false).unwrap();
        sandbox::grant(&base.join("other"), To::One("box2"), false).unwrap();
        sandbox::grant(&base.join("read"), To::AllRead, false).unwrap();
        // like the daemon's: made without security attributes
        let name = format!(r"\\.\pipe\winlinux-test-{}", std::process::id());
        // SAFETY: NUL-terminated name; the handle is owned.
        let daemon = Owned(unsafe {
            use windows_sys::Win32::System::Pipes::CreateNamedPipeW;
            let name = sandbox::wide(&name);
            CreateNamedPipeW(name.as_ptr(), 3, 0, 255, 4096, 4096, 0, std::ptr::null())
        });
        assert_ne!(daemon.0, INVALID_HANDLE_VALUE);
        // SAFETY: no other test of this crate reads these variables.
        unsafe {
            std::env::set_var("WINLINUX_PROBE", &base);
            std::env::set_var("WINLINUX_PIPE", &name);
        }
        let job = format!("box1test{}", std::process::id());
        let l = Launcher::new("box1", create_job(&job, Limits::default()).unwrap()).unwrap();
        assert!(create_job(&job, Limits::default()).is_err()); // nobody can prepare ours
        let b = Broker {
            launcher: l,
            mounts: vec![HostMount {
                at: vec![b"m".to_vec()],
                host: base.join("other"),
                ro: true,
            }],
            settings: "7".into(),
            net: Vec::new,
        };
        let b = broker::serve("box1", b).unwrap();
        // a client that is not in the container's job gets no answer
        let mut f = std::fs::File::options();
        let mut f = f
            .read(true)
            .write(true)
            .open(r"\\.\pipe\winlinux-broker-box1")
            .unwrap();
        let _ = f.write_all(b"\x10\0\0\0\0\0\0\0\x08\0\0\0settings");
        assert_eq!(f.read(&mut [0; 9]).unwrap_or(0), 0);
        let std = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|n| {
            // SAFETY: our own standard handles.
            unsafe {
                let h = GetStdHandle(n);
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                h
            }
        });
        let env = sandbox::environment("box1", &["USERPROFILE"]);
        let args = "supervise::tests::confined --exact --nocapture";
        let p = b.launcher.spawn(args, &env, std, &[]).unwrap();
        let code = wait(p.process).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(code, 0, "see the output of the probe above");
    }

    fn probe() {
        use std::fs::{read, read_dir, write};
        use windows_sys::Win32::System::Registry::*;
        sandbox::enter().unwrap();
        let var = |k: &str| std::env::var(k).unwrap();
        let base = PathBuf::from(var("WINLINUX_PROBE"));
        let win = PathBuf::from(var("SYSTEMROOT"));
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // what it needs
        write(base.join("own/g"), "y").unwrap();
        assert_eq!(read(base.join("own/f")).unwrap(), b"x");
        assert_eq!(read(base.join("read/f")).unwrap(), b"x");
        assert!(read(win.join("System32/kernel32.dll")).is_ok());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        // the broker: only the mounts, and nothing to write in a read-only one
        assert_eq!(broker::settings(), Ok(7.into()));
        let open = |p: &str, w| broker::open(base.join(p).to_str().unwrap().as_bytes(), w);
        assert!(open("other/f", false).is_ok());
        assert_eq!(open("other/f", true).err(), Some(engine_abi::errno::EROFS));
        assert_eq!(open("own/f", false).err(), Some(engine_abi::errno::EACCES));
        // what it must not get at
        assert!(read(win.join("win.ini")).is_err());
        assert!(read_dir(var("USERPROFILE")).is_err());
        assert!(read(repo.join("Cargo.toml")).is_err());
        assert!(read(base.join("other/f")).is_err());
        for d in ["read", "other", "."] {
            assert!(write(base.join(d).join("g"), "y").is_err(), "{d}");
        }
        assert!(write(repo.join("probe.tmp"), "y").is_err());
        let mut pipe = std::fs::File::options();
        let e = pipe
            .read(true)
            .write(true)
            .open(var("WINLINUX_PIPE"))
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
        assert!(write(win.join("Temp/probe.tmp"), "y").is_err());
        let cmd = win.join("System32/cmd.exe");
        assert!(
            std::process::Command::new(cmd)
                .arg("/c")
                .arg("ver")
                .spawn()
                .is_err()
        );
        let outer: u32 = var(sandbox::ENV_SUPERVISOR).parse().unwrap();
        for right in [
            PROCESS_VM_READ,
            PROCESS_VM_WRITE,
            PROCESS_DUP_HANDLE,
            PROCESS_CREATE_THREAD,
            PROCESS_TERMINATE,
        ] {
            // SAFETY: plain call; a handle would only be compared to null.
            assert!(unsafe { OpenProcess(right, 0, outer) }.is_null(), "{right}");
        }
        for k in ["Software", "Environment", ""] {
            let mut h = std::ptr::null_mut();
            let k = sandbox::wide(k);
            // SAFETY: NUL-terminated name, valid out-pointer.
            let e = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, k.as_ptr(), 0, KEY_READ, &mut h) };
            assert_eq!(e, ERROR_ACCESS_DENIED);
        }
    }

    #[test]
    fn program_name_is_cut_off() {
        for (all, rest) in [
            (r#""C:\a b\w.exe" run "x y""#, r#"run "x y""#),
            (r#"w.exe  exec a"#, "exec a"),
            (r#"C:\"a b"\w.exe run"#, "run"),
            ("w.exe", ""),
        ] {
            assert_eq!(after_program(all), rest);
        }
    }
}
