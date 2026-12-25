//! The outer half of a sandboxed `run`/`exec` (engine_vfs::sandbox): this process stays
//! outside, starts itself again (same command line) as a confined process of the container,
//! serves that process's requests and passes on its exit status.
use crate::{Limits, claim, create_job, network_of, new_id, valid_id};
use engine_vfs::broker::{self, Broker};
use engine_vfs::hostfs::{HostMount, parse_volume};
use engine_vfs::job::name as job_name;
use engine_vfs::sandbox::{self, Launcher, Owned, To};
use engine_vfs::{Store, open_volume};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, OpenJobObjectW, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::*;

/// What of `run`'s options concerns the outside.
pub struct Run {
    pub env: Vec<String>,
    pub volumes: Vec<String>,
    pub tmpfs: Vec<String>,
    pub host_elf: Option<PathBuf>,
    pub network: Option<String>,
    pub limits: Limits,
    pub keep: bool,
    pub cid: Option<String>,
    /// The file of a custom seccomp profile.
    pub seccomp: Option<PathBuf>,
}

pub fn run(store: &Store, r: Run) -> Result<i32, String> {
    let id = r.cid.unwrap_or_else(new_id);
    if !valid_id(&id) {
        return Err(format!("invalid container id {id}"));
    }
    let at = |step: &'static str| move |e: std::io::Error| format!("{step}: {e}");
    let owner = claim(store, &id, r.keep)?;
    let dir = store.container_dir(&id);
    let code = (|| {
        sandbox::prepare_store(store).map_err(at("prepare the image store"))?;
        sandbox::grant(&dir, To::One(&id), false).map_err(at("container folder"))?;
        let mut mounts = Vec::new();
        let mut sids = Vec::new();
        let volumes = r.volumes.iter();
        let volumes = volumes.map(|v| resolve(store, v, &mut mounts, &mut sids));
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
        let job = create_job(&id, r.limits).map_err(at("container job"))?;
        let done = Arc::new(Mutex::new(false));
        // a second handle: `job` goes to the launcher, which the broker keeps
        let kill = open_job(&id, JOB_OBJECT_TERMINATE).ok_or("container job")?;
        let dns = engine_syscalls::net::host_dns(); // not visible from inside
        let seccomp = r.seccomp.as_deref().map(crate::read_profile).transpose()?;
        let settings = json!({"volumes": volumes, "net": net, "host_elf": elf, "dns": dns,
            "seccomp": seccomp});
        let b = Broker {
            launcher: Launcher::new(&id, job, &sids).map_err(at("sandbox"))?,
            mounts,
            settings: settings.to_string(),
            net: engine_syscalls::netlink::wire_ifaces,
            ping: engine_syscalls::icmp::ask,
            plan: engine_cpu::plan::serve,
            spares: Default::default(),
            kept: Default::default(),
        };
        let b = broker::serve(&id, b).map_err(|e| format!("broker: {e}"))?;
        if let Some(max) = hard_limit(r.limits.storage, &r.tmpfs)? {
            let (dir, job) = (dir.clone(), kill.0 as usize);
            let running = done.clone();
            std::thread::spawn(move || watch_size(&dir, max, job as _, &running));
        }
        let code = start(store, &b.launcher, &id, &r.env).and_then(wait);
        // from here on the watcher does not touch the job
        *done.lock().unwrap() = true;
        b.launcher.end(137); // what init left behind (docker semantics)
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

/// `apart`: in a job of its own (`docker cp` while the container's is frozen).
/// shortcut: the broker refuses it, so a paused container's bind mounts cannot be copied.
pub fn exec(store: &Store, cid: &str, env: &[String], apart: bool) -> Result<i32, String> {
    let job = Some(cid).filter(|c| valid_id(c));
    let job = job.and_then(|c| open_job(c, JOB_OBJECT_ASSIGN_PROCESS | JOB_OBJECT_QUERY));
    let job = job.ok_or_else(|| format!("container {cid} is not running"))?;
    let sids = sandbox::volumes_of(&job).map_err(|e| e.to_string())?;
    let job = if apart { own_job()? } else { job };
    let l = Launcher::new(cid, job, &sids).map_err(|e| e.to_string())?;
    let p = start(store, &l, cid, env)?;
    drop(l); // the job must close with the container's supervisor
    wait(p)
}

fn own_job() -> Result<Owned, String> {
    // SAFETY: an unnamed job with default security; the handle is owned.
    let h = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    match h.is_null() {
        true => Err(format!("job: {}", std::io::Error::last_os_error())),
        false => Ok(Owned(h)),
    }
}

const JOB_OBJECT_ASSIGN_PROCESS: u32 = 1; // these are not in windows-sys
const JOB_OBJECT_QUERY: u32 = 4;
const JOB_OBJECT_TERMINATE: u32 = 8;

fn open_job(id: &str, access: u32) -> Option<Owned> {
    // SAFETY: NUL-terminated name; the handle is owned.
    let h = unsafe { OpenJobObjectW(access, 0, job_name(id).as_ptr()) };
    (!h.is_null()).then_some(Owned(h))
}

/// Makes a `-v` spec usable from inside: for a volume the container gets its SID, a host
/// directory or file is served by the broker. Returns the spec with a resolved path.
fn resolve(
    store: &Store,
    spec: &str,
    mounts: &mut Vec<HostMount>,
    sids: &mut Vec<String>,
) -> Result<String, String> {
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
    if let Some(vol) = open_volume(store, &host, false).map_err(err)? {
        sandbox::grant(&host, To::Volume, false).map_err(err)?;
        // the container fills an empty volume from its image, a read-only one too
        let empty = vol.is_empty_volume() == Ok(true);
        sids.push(sandbox::volume_sid(&host, v.ro && !empty).map_err(err)?);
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

    engine_syscalls::tty::save_console(); // in case the child is killed
    // SAFETY: a handler that only returns a constant.
    unsafe { SetConsoleCtrlHandler(Some(ignore_keys), 1) };
    l.spawn(&arguments(), &block, sandbox::std_handles(), &[])
        .map(|s| s.process)
        .map_err(|e| e.to_string())
}

/// What the container's directory may hold at most: its limits (which its own processes
/// keep, unless they are hostile) and room for metadata. None without `--storage-opt`: a
/// container that may write everywhere needs no limit for its tmpfs.
fn hard_limit(storage: Option<u64>, tmpfs: &[String]) -> Result<Option<u64>, String> {
    let Some(storage) = storage else {
        return Ok(None);
    };
    let mut max = storage;
    for t in tmpfs {
        max = max.saturating_add(crate::tmpfs_size(t)?.unwrap_or(storage));
    }
    Ok(Some(max.saturating_add(max / 8).saturating_add(64 << 20)))
}

/// Ends the container when its directory outgrows `max`.
fn watch_size(dir: &Path, max: u64, job: HANDLE, done: &Mutex<bool>) {
    loop {
        let t = std::time::Instant::now();
        let mut size = dir_size(dir, false);
        if size > max {
            size = dir_size(dir, true); // holes take no space
        }
        let done = done.lock().unwrap();
        if *done {
            return;
        }
        if size > max {
            eprintln!("winlinux: the container wrote {size} bytes, past its storage limit: killed");
            // SAFETY: the handle is open until `done` is set, which the lock prevents.
            unsafe { TerminateJobObject(job, 137) };
            return;
        }
        drop(done);
        // at most a few percent of the time in a large tree
        std::thread::sleep((t.elapsed() * 20).max(Duration::from_secs(1)));
    }
}

/// Bytes of the files below `dir`, without following links out of it; `on_disk`: without the
/// holes of sparse ones, which takes a call more for each file.
/// shortcut: files that are deleted but still open are not seen, until a hostile program
/// uses that; their space comes back when it ends.
fn dir_size(dir: &Path, on_disk: bool) -> u64 {
    // the \\?\ form, for paths of any length
    let mut todo = vec![dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf())];
    let mut n = 0;
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            match e.file_type() {
                Ok(t) if t.is_symlink() => continue, // junctions too
                Ok(t) if t.is_dir() => todo.push(e.path()),
                _ => {}
            }
            n += stream_sizes(&e.path(), on_disk);
        }
    }
    n
}

/// All data of a file or directory, with its named streams.
fn stream_sizes(path: &Path, on_disk: bool) -> u64 {
    use windows_sys::Win32::Storage::FileSystem::*;
    let mut n = 0;
    // SAFETY: NUL-terminated path; the structure is what the level names; the search
    // handle is closed below.
    unsafe {
        let mut d: WIN32_FIND_STREAM_DATA = std::mem::zeroed();
        let p = (&raw mut d).cast();
        let h = FindFirstStreamW(sandbox::wide(path).as_ptr(), FindStreamInfoStandard, p, 0);
        if h == INVALID_HANDLE_VALUE {
            return 0;
        }
        loop {
            let mut size = d.StreamSize.max(0) as u64;
            if on_disk {
                let name = d.cStreamName.split(|&c| c == 0).next().unwrap_or_default();
                let mut stream = path.as_os_str().to_owned();
                stream.push(String::from_utf16_lossy(name));
                let mut high = 0;
                let low = GetCompressedFileSizeW(sandbox::wide(stream).as_ptr(), &mut high);
                if (low, high) != (INVALID_FILE_SIZE, 0) {
                    size = size.min((high as u64) << 32 | low as u64);
                }
            }
            n += size;
            if FindNextStreamW(h, p) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    n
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
        for d in ["own", "other", "read", "vol", "vol-ro", "vol-other"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
            std::fs::write(base.join(d).join("f"), "x").unwrap();
        }
        sandbox::grant(&base.join("own"), To::One("box1"), false).unwrap();
        sandbox::grant(&base.join("other"), To::One("box2"), false).unwrap();
        sandbox::grant(&base.join("read"), To::AllRead, false).unwrap();
        for v in ["vol", "vol-ro", "vol-other"] {
            // older versions opened volumes to every container
            sandbox::grant(&base.join(v), To::AllRead, false).unwrap();
            sandbox::grant(&base.join(v), To::Volume, false).unwrap();
        }
        let sids = [("vol", false), ("vol-ro", true)];
        let sids = sids.map(|(v, ro)| sandbox::volume_sid(&base.join(v), ro).unwrap());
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
        let box1 = create_job(&job, Limits::default()).unwrap();
        let l = Launcher::new("box1", box1, &sids).unwrap();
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
            ping: |_, _, _| None,
            plan: |_, _, _, _, _| Some(b"plan".to_vec()),
            spares: Default::default(),
            kept: Default::default(),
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
        let query = open_job(&job, JOB_OBJECT_QUERY).unwrap();
        assert_eq!(sandbox::volumes_of(&query).unwrap(), sids); // what `exec` gives its process
        let code = wait(p.process).unwrap();
        b.launcher.end(0);
        assert!(b.launcher.spawn(args, &env, std, &[]).is_err());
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
        write(base.join("vol/g"), "y").unwrap();
        assert_eq!(read(base.join("vol/f")).unwrap(), b"x");
        assert_eq!(read(base.join("vol-ro/f")).unwrap(), b"x");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        // a request larger than a pipe's buffer; one that lies about its length
        let code = vec![0x90; 5 << 20];
        assert_eq!(broker::plan(&[], &code, &[], &[]).unwrap(), b"plan");
        assert_eq!(broker::plan(&[], &[], &[1; 48], &[]), None, "no such blob");
        let mut liar = std::fs::File::options();
        let liar = liar.read(true).write(true);
        let mut liar = liar.open(r"\\.\pipe\winlinux-broker-box1").unwrap();
        liar.write_all(b"\x10\0\0\0\0\0\0\0\xff\0\0\0settings")
            .unwrap();
        assert!(!matches!(liar.read(&mut [0; 9]), Ok(1..)));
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
        for d in ["other", "vol-other"] {
            assert!(read(base.join(d).join("f")).is_err(), "{d}");
        }
        for d in ["read", "other", "vol-ro", "vol-other", "."] {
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
    fn size_watcher() {
        assert_eq!(hard_limit(None, &["/x:size=1m".into()]), Ok(None));
        let max = hard_limit(Some(8 << 20), &["/x:size=8m".into(), "/y".into()]);
        assert_eq!(max, Ok(Some((27 << 20) + (64 << 20))));
        let dir = std::env::temp_dir().join(format!("winlinux-size-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        let open = std::fs::File::create(dir.join("a/b/f")).unwrap();
        open.set_len(5000).unwrap(); // still open: the directory entry says 0
        std::fs::write(dir.join("g"), "123").unwrap();
        std::fs::write(dir.join(r".\g:hidden"), "4567").unwrap();
        std::fs::write(dir.join(r".\a:hidden"), "89").unwrap();
        assert_eq!(dir_size(&dir, false), 5009);
        engine_vfs::sparse::set(&open).unwrap();
        open.set_len(1 << 30).unwrap();
        assert_eq!(dir_size(&dir, false), (1 << 30) + 9);
        let small = dir_size(&dir, true);
        assert!(small <= 1 << 20, "{small}");
        drop(open);
        std::fs::remove_dir_all(&dir).unwrap();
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
