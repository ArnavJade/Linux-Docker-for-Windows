mod crash;
mod runcfg;
use clap::{Parser, Subcommand};
use engine_syscalls::Process;
use engine_vfs::overlay::{Resolved, split};
use engine_vfs::{Store, load_image, mount_container};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "winlinux",
    about = "Run Linux containers natively on Windows (no VM)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once at startup
enum Cmd {
    /// Pull an image (linux/amd64) from a registry
    Pull { image: String },
    /// List pulled images
    Images,
    /// List a directory (or show a file) inside an image's merged filesystem
    InspectFs {
        image: String,
        #[arg(default_value = "/")]
        path: String,
    },
    /// Run a command in a new container from IMAGE (like `docker run --rm`)
    Run {
        /// Trace syscalls to stderr
        #[arg(long)]
        strace: bool,
        /// Copy a host Linux executable into the container root and run it
        #[arg(long)]
        host_elf: Option<std::path::PathBuf>,
        /// Set environment variables (KEY=VALUE, or KEY to take the host's value)
        #[arg(short, long = "env")]
        env: Vec<String>,
        /// Working directory inside the container (created if missing)
        #[arg(short, long)]
        workdir: Option<String>,
        /// Username or UID (format: <name|uid>[:<group|gid>])
        #[arg(short, long)]
        user: Option<String>,
        /// Overwrite the default ENTRYPOINT of the image
        #[arg(long)]
        entrypoint: Option<String>,
        /// Allocate a pseudo-TTY (sets TERM=xterm). shortcut: the console is attached
        /// whenever stdio is one; -t only changes the environment until the pty work.
        #[arg(short, long)]
        tty: bool,
        /// Keep STDIN open (accepted; stdin is always connected)
        #[arg(short, long)]
        interactive: bool,
        /// Keep the container's writable layer after exit
        #[arg(long)]
        keep: bool,
        /// Bind mount a host directory or file: HOSTPATH:CONTAINERPATH[:ro]
        #[arg(short = 'v', long = "volume")]
        volume: Vec<String>,
        /// Memory limit, e.g. 128m, 1g (bytes with optional b/k/m/g suffix)
        #[arg(short = 'm', long, value_parser = parse_memory)]
        memory: Option<u64>,
        /// CPU limit as a number of CPUs, e.g. 0.5 or 1.5
        #[arg(long, value_parser = parse_cpus)]
        cpus: Option<f64>,
        /// Max number of processes (<= 0 = unlimited)
        #[arg(long, allow_negative_numbers = true)]
        pids_limit: Option<i64>,
        /// Internal (winlinux-dockerd): force the container id / hostname
        #[arg(long, hide = true)]
        cid: Option<String>,
        image: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Internal: continue a forked guest process from the snapshot on inherited HANDLE
    #[command(name = "__fork", hide = true)]
    Fork { handle: u64 },
}

/// Mount spec a forked child needs: [store root, image, container id, -v specs...].
fn mount_from_args(a: &[String]) -> Result<engine_vfs::Overlay, String> {
    let [root, image, id, vols @ ..] = a else {
        return Err("bad mount args".into());
    };
    let store = Store::new(root).map_err(|e| e.to_string())?;
    let rec = load_image(&store, image).map_err(|e| e.to_string())?;
    let mut ov = mount_container(&store, &rec, id).map_err(|e| e.to_string())?;
    for v in vols {
        ov.add_mount(open_volume(v)?.0);
    }
    Ok(ov)
}

/// Parses a `-v` spec; a missing host directory is created (like `docker -v`).
/// Returns the mount and whether it binds a single file.
fn open_volume(spec: &str) -> Result<(engine_vfs::hostfs::HostMount, bool), String> {
    let v = engine_vfs::hostfs::parse_volume(spec)?;
    if !v.host.exists() {
        std::fs::create_dir_all(&v.host).map_err(|e| format!("{spec}: {e}"))?;
    }
    let host = std::fs::canonicalize(&v.host).map_err(|e| format!("{spec}: {e}"))?;
    let file = host.is_file();
    let m = engine_vfs::hostfs::HostMount {
        at: v.guest,
        host,
        ro: v.ro,
    };
    Ok((m, file))
}

/// Creates each mount point in the overlay (like Docker) and activates the mounts.
fn add_volumes(p: &mut Process, vols: &[String]) -> Result<(), String> {
    for v in vols {
        let (m, file) = open_volume(v)?;
        let comps: Vec<&[u8]> = m.at.iter().map(|c| c.as_slice()).collect();
        let (name, parent) = comps.split_last().unwrap();
        p.ensure_dir(parent, 0o755)
            .map_err(|e| format!("{v}: mkdir: errno {e}"))?;
        if file {
            let parent: Vec<Vec<u8>> = parent.iter().map(|c| c.to_vec()).collect();
            let dir = p
                .vfs
                .ov
                .walk(&parent)
                .map_err(|e| format!("{v}: errno {e}"))?;
            if matches!(p.vfs.ov.lookup(&dir, name), Ok(None)) {
                p.vfs
                    .create_file(&parent, name, 0o644, (0, 0))
                    .map_err(|e| format!("{v}: errno {e}"))?;
            }
        } else {
            p.ensure_dir(&comps, 0o755)
                .map_err(|e| format!("{v}: mkdir: errno {e}"))?;
        }
        p.vfs.ov.add_mount(m);
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct Limits {
    memory: Option<u64>,
    cpus: Option<f64>,
    pids: Option<u32>,
}

/// docker-style byte count: a number with an optional b/k/m/g suffix (case-insensitive).
fn parse_memory(s: &str) -> Result<u64, String> {
    let l = s.to_ascii_lowercase();
    let (num, mul) = match l.chars().last() {
        Some('b') => (&l[..l.len() - 1], 1u64),
        Some('k') => (&l[..l.len() - 1], 1 << 10),
        Some('m') => (&l[..l.len() - 1], 1 << 20),
        Some('g') => (&l[..l.len() - 1], 1 << 30),
        _ => (l.as_str(), 1),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid memory size: {s}"))?;
    n.checked_mul(mul)
        .filter(|&b| b > 0)
        .ok_or_else(|| format!("invalid memory size: {s}"))
}

fn parse_cpus(s: &str) -> Result<f64, String> {
    s.parse::<f64>()
        .ok()
        .filter(|c| c.is_finite() && *c > 0.0)
        .ok_or_else(|| format!("invalid --cpus: {s}"))
}

/// Puts this process (and so every forked child) in a kill-on-close job: when the
/// container's init exits, the rest of the container dies with it (docker semantics).
/// The job also carries the `--memory/--cpus/--pids-limit` limits.
fn contain_children(lim: Limits) {
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: plain Win32 calls on a job we create; the handle is deliberately leaked
    // so the job lives exactly as long as this process.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(m) = lim.memory {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = m as usize;
        }
        if let Some(p) = lim.pids {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = p;
        }
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if let Some(c) = lim.cpus {
            let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            let mut r: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
            r.ControlFlags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            r.Anonymous.CpuRate = ((c / ncpu * 10000.0).round() as u32).clamp(1, 10000);
            SetInformationJobObject(
                job,
                JobObjectCpuRateControlInformation,
                &r as *const _ as _,
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            );
        }
        if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
            eprintln!("winlinux: warning: cannot create container job; children may outlive init");
        }
    }
}

fn mode_str(mode: u32) -> String {
    let t = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let mut s = String::from(t);
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        s.push(if mode & (0o400 >> i) != 0 { c } else { '-' });
    }
    s
}

/// `docker run`: returns the container's exit status.
fn run_container(
    store: &Store,
    image: &str,
    mut cmd: Vec<String>,
    env: Vec<String>,
    workdir: Option<String>,
    user: Option<String>,
    entrypoint: Option<String>,
    tty: bool,
    host_elf: Option<std::path::PathBuf>,
    strace: bool,
    keep: bool,
    volumes: Vec<String>,
    limits: Limits,
    cid: Option<String>,
) -> Result<i32, String> {
    let rec = load_image(store, image).map_err(|e| e.to_string())?;
    let cfg = &rec["config"]["config"];
    let strs = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let id = cid.unwrap_or_else(|| {
        format!(
            "{:012x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                & 0xffff_ffff_ffff
        )
    });
    let owner = store
        .claim_container(&id, keep)
        .map_err(|e| e.to_string())?;
    {
        // Leftovers of killed runs (no --rm cleanup happened); off the start path.
        let s = store.clone();
        std::thread::spawn(move || s.sweep_containers(std::time::Duration::from_secs(60)));
    }
    let ov = mount_container(store, &rec, &id).map_err(|e| e.to_string())?;
    contain_children(limits);
    let mut p = Process::new(ov, &id, strace)?;
    p.mount_args = vec![
        store.root.to_string_lossy().into_owned(),
        image.to_string(),
        id.clone(),
    ];
    p.mount_args.extend(volumes.iter().cloned());
    add_volumes(&mut p, &volumes)?;
    if let Some(h) = &host_elf {
        let data = std::fs::read(h).map_err(|e| format!("{}: {e}", h.display()))?;
        let name = h.file_name().unwrap().to_string_lossy().into_owned();
        let node = p
            .vfs
            .create_file(&[], name.as_bytes(), 0o755, (0, 0))
            .map_err(|e| format!("copy {name}: errno {e}"))?;
        std::fs::write(p.vfs.ov.data_path(&node).unwrap(), data).map_err(|e| e.to_string())?;
        if cmd.is_empty() {
            cmd.push(format!("/{name}"));
        }
    }
    if host_elf.is_none() {
        let (ep, img_cmd) = (strs(&cfg["Entrypoint"]), strs(&cfg["Cmd"]));
        cmd = runcfg::merge_cmd(entrypoint.as_deref(), cmd, ep, img_cmd);
    }
    if cmd.is_empty() {
        return Err("No command specified".into());
    }
    let read = |path: &str| -> Option<String> {
        match p.lookup(-100, path.as_bytes(), true) {
            Ok(engine_syscalls::vfs::Target::Ov { node, .. }) => p
                .vfs
                .ov
                .data_path(&node)
                .and_then(|f| std::fs::read(f).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        }
    };
    let spec = user.unwrap_or_else(|| cfg["User"].as_str().unwrap_or("").to_string());
    let xu = runcfg::resolve_user(
        &spec,
        read("/etc/passwd").as_deref(),
        read("/etc/group").as_deref(),
    )?;
    let envs = runcfg::build_env(
        &strs(&cfg["Env"]),
        &env,
        |k| std::env::var(k).ok(),
        &id,
        tty,
        &xu.home,
    );
    // Like Docker: generated resolv.conf / hosts / hostname (host network namespace).
    let mut dns = engine_syscalls::net::host_dns();
    if dns.is_empty() {
        dns = vec!["8.8.8.8".into(), "8.8.4.4".into()]; // Docker's fallback
    }
    let resolv: String = dns.iter().map(|d| format!("nameserver {d}\n")).collect();
    let hosts = format!(
        "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\t{id}\n"
    );
    for (path, data) in [
        ("/etc/resolv.conf", resolv),
        ("/etc/hosts", hosts),
        ("/etc/hostname", format!("{id}\n")),
    ] {
        if let Err(e) = p.put_file(path.as_bytes(), data.as_bytes()) {
            eprintln!("winlinux: warning: cannot write {path}: errno {e}");
        }
    }
    if let Err(e) = p.ensure_dir(&[b"dev", b"shm"], 0o1777) {
        eprintln!("winlinux: warning: cannot create /dev/shm: errno {e}");
    }
    let wd = workdir
        .or_else(|| cfg["WorkingDir"].as_str().map(String::from))
        .filter(|w| !w.is_empty())
        .unwrap_or_else(|| "/".into());
    if !wd.starts_with('/') {
        return Err(format!(
            "the working directory '{wd}' is invalid, it needs to be an absolute path"
        ));
    }
    // Like Docker: a missing working directory is created (root-owned, 0755).
    if p.set_cwd(wd.as_bytes()) == Err(engine_abi::errno::ENOENT) {
        let comps: Vec<&[u8]> = wd
            .split('/')
            .filter(|c| !c.is_empty())
            .map(str::as_bytes)
            .collect();
        p.ensure_dir(&comps, 0o755)
            .map_err(|e| format!("mkdir {wd}: errno {e}"))?;
    }
    p.set_cwd(wd.as_bytes())
        .map_err(|e| format!("workdir {wd}: errno {e}"))?;
    {
        let mut c = p.cred.lock().unwrap();
        c.uid = [xu.uid; 3];
        c.gid = [xu.gid; 3];
        c.groups = xu.groups;
    }
    // Like runc: a bare command name is looked up in the container's PATH.
    let mut exe = cmd[0].clone();
    if !exe.contains('/') {
        let path = envs
            .iter()
            .rev()
            .find_map(|e| e.strip_prefix("PATH="))
            .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        exe = path
            .split(':')
            .map(|d| format!("{d}/{exe}"))
            .find(|c| {
                matches!(
                    p.lookup(-100, c.as_bytes(), true),
                    Ok(engine_syscalls::vfs::Target::Ov { node, .. }) if node.inode.is_reg()
                )
            })
            .ok_or_else(|| format!("{exe}: executable file not found in $PATH"))?;
    }
    let argv = cmd.iter().map(|a| a.as_bytes().to_vec()).collect();
    let envp = envs.iter().map(|e| e.as_bytes().to_vec()).collect();
    let ctx = p
        .exec(exe.as_bytes(), argv, envp)
        .map_err(|e| format!("exec {exe}: errno {e}"))?;
    let p = std::sync::Arc::new(p);
    engine_syscalls::tty::save_console();
    let code = p.run(ctx).docker_code();
    engine_syscalls::tty::restore_console();
    drop(p);
    drop(owner); // the unshared lock file would block the delete
    if !keep {
        let _ = std::fs::remove_dir_all(store.container_dir(&id));
    }
    Ok(code)
}

fn run(cli: Cli) -> Result<(), String> {
    let store = Store::open_default().map_err(|e| e.to_string())?;
    match cli.cmd {
        Cmd::Pull { image } => {
            let rec = engine_vfs::registry::pull(&store, &image, &mut |m| eprintln!("{m}"))
                .map_err(|e| e.to_string())?;
            println!(
                "pulled {} ({})",
                rec["name"].as_str().unwrap_or("?"),
                rec["manifest_digest"].as_str().unwrap_or("?")
            );
        }
        Cmd::Images => {
            for i in engine_vfs::list_images(&store).map_err(|e| e.to_string())? {
                println!("{i}");
            }
        }
        Cmd::InspectFs { image, path } => {
            let rec = load_image(&store, &image).map_err(|e| e.to_string())?;
            let o = mount_container(&store, &rec, "_inspect").map_err(|e| e.to_string())?;
            let (comps, node) = match o
                .resolve(&[], path.as_bytes(), true, &|_| false)
                .map_err(|e| format!("errno {e}"))?
            {
                Resolved::Found { comps, node } => (comps, node),
                _ => return Err(format!("{path}: not found")),
            };
            let entries = if node.inode.is_dir() {
                o.readdir(&node).map_err(|e| format!("errno {e}"))?
            } else {
                vec![(comps.last().cloned().unwrap_or_default(), node)]
            };
            for (name, n) in entries {
                let i = &n.inode;
                let tgt = o
                    .read_link(&n)
                    .map(|t| format!(" -> {}", String::from_utf8_lossy(&t)))
                    .unwrap_or_default();
                println!(
                    "{} {:>3} {:>5} {:>5} {:>9} {}{}",
                    mode_str(i.mode),
                    i.nlink,
                    i.uid,
                    i.gid,
                    o.size_of(&n),
                    String::from_utf8_lossy(&name),
                    tgt
                );
            }
            let _ = split; // re-exported helper kept for path tooling
        }
        Cmd::Fork { handle } => {
            let exit = engine_syscalls::fork::child_main(handle, mount_from_args)?;
            std::process::exit(exit.win_code() as i32);
        }
        Cmd::Run {
            strace,
            host_elf,
            env,
            workdir,
            user,
            entrypoint,
            tty,
            interactive: _,
            keep,
            volume,
            memory,
            cpus,
            pids_limit,
            cid,
            image,
            cmd,
        } => {
            let limits = Limits {
                memory,
                cpus,
                pids: pids_limit
                    .filter(|&p| p > 0)
                    .map(|p| p.min(u32::MAX as i64) as u32),
            };
            let code = run_container(
                &store, &image, cmd, env, workdir, user, entrypoint, tty, host_elf, strace, keep,
                volume, limits, cid,
            )
            .unwrap_or_else(|e| {
                eprintln!("winlinux: {e}");
                // docker run: 127 command not found, 126 not executable, 125 setup error
                let exec = e.starts_with("exec ");
                if e.contains("not found in $PATH") || exec && e.ends_with(": errno 2") {
                    127
                } else if exec && e.ends_with(": errno 13") {
                    126
                } else {
                    125
                }
            });
            use std::io::Write;
            let _ = std::io::stdout().flush();
            std::process::exit(code);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    crash::install();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("winlinux: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[test]
    fn memory_suffixes() {
        assert_eq!(parse_memory("128m"), Ok(128 << 20));
        assert_eq!(parse_memory("1G"), Ok(1 << 30));
        assert_eq!(parse_memory("512k"), Ok(512 << 10));
        assert_eq!(parse_memory("4096"), Ok(4096));
        assert_eq!(parse_memory("10b"), Ok(10));
        assert!(
            parse_memory("0").is_err() && parse_memory("m").is_err() && parse_memory("1x").is_err()
        );
    }

    #[test]
    fn cpus() {
        assert_eq!(parse_cpus("1.5"), Ok(1.5));
        assert!(
            parse_cpus("0").is_err() && parse_cpus("-1").is_err() && parse_cpus("abc").is_err()
        );
    }
}
