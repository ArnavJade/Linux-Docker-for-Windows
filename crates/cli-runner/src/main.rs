mod crash;
mod publish;
mod runcfg;
mod supervise;
use clap::{Parser, Subcommand};
use engine_syscalls::Process;
use engine_vfs::overlay::{Resolved, split};
use engine_vfs::sandbox::{self, Owned};
use engine_vfs::{Store, load_image, mount_container, mount_forked};
use serde_json::{Value, json};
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
    /// Pull an image from a registry
    Pull {
        /// linux/amd64 (default) or linux/arm64
        #[arg(long)]
        platform: Option<String>,
        image: String,
    },
    /// List pulled images
    Images,
    /// Delete the files of removed images and containers from the store
    Prune,
    /// List a directory (or show a file) inside an image's merged filesystem
    InspectFs {
        image: String,
        #[arg(default_value = "/")]
        path: String,
    },
    /// Run a command in a new container from IMAGE (like `docker run --rm`)
    Run {
        /// linux/amd64 (default) or linux/arm64
        #[arg(long)]
        platform: Option<String>,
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
        /// Allocate a pseudo-TTY (sets TERM=xterm). A console on stdio is always the
        /// container's terminal; otherwise -t gives it a software pty.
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
        /// Mount an empty directory that lasts for this run: PATH[:size=64m,mode=1777,ro]
        #[arg(long)]
        tmpfs: Vec<String>,
        /// Size of /dev/shm, e.g. 1g (default: no limit, and `df` shows the disk)
        #[arg(long, value_parser = parse_memory)]
        shm_size: Option<u64>,
        /// Limit of what the container may write to its own files: size=10g
        #[arg(long, value_parser = parse_storage)]
        storage_opt: Option<u64>,
        /// Memory limit, e.g. 128m, 1g (bytes with optional b/k/m/g suffix)
        #[arg(short = 'm', long, value_parser = parse_memory)]
        memory: Option<u64>,
        /// CPU limit as a number of CPUs, e.g. 0.5 or 1.5
        #[arg(long, value_parser = parse_cpus)]
        cpus: Option<f64>,
        /// Max number of processes (<= 0 = unlimited)
        #[arg(long, allow_negative_numbers = true)]
        pids_limit: Option<i64>,
        /// Network: host (default), bridge (default with -p or --ip) or none
        #[arg(long, visible_alias = "net")]
        network: Option<String>,
        /// Container address on the bridge (172.17-31.x.x; default: a free one)
        #[arg(long)]
        ip: Option<std::net::Ipv4Addr>,
        /// Publish a container port: [HOSTIP:][HOSTPORT:]PORT[/tcp|udp]
        #[arg(short, long, value_parser = publish::parse)]
        publish: Vec<Vec<publish::Port>>,
        /// Extra /etc/hosts entry NAME:IP (IP `host-gateway` = the Windows host)
        #[arg(long)]
        add_host: Vec<String>,
        /// DNS server (default: the host's)
        #[arg(long)]
        dns: Vec<String>,
        /// Container host name (default: its id)
        #[arg(long)]
        hostname: Option<String>,
        /// Add a Linux capability (NET_ADMIN, CAP_SYS_PTRACE, ALL, ...)
        #[arg(long)]
        cap_add: Vec<String>,
        /// Drop a Linux capability (or ALL)
        #[arg(long)]
        cap_drop: Vec<String>,
        /// Every capability
        #[arg(long)]
        privileged: bool,
        /// `seccomp=unconfined|FILE` (default: Docker's profile), `no-new-privileges`
        #[arg(long)]
        security_opt: Vec<String>,
        /// Internal (winlinux-dockerd): force the container id / hostname
        #[arg(long, hide = true)]
        cid: Option<String>,
        /// `docker cp` of a stopped container, as for exec
        #[arg(long, hide = true)]
        archive: Option<String>,
        /// The image, then the command: everything after the image belongs to it
        #[arg(trailing_var_arg = true, required = true, value_names = ["IMAGE", "COMMAND"])]
        image: Vec<String>,
    },
    /// Run a command in a running container (like `docker exec`)
    Exec {
        /// Trace syscalls to stderr
        #[arg(long)]
        strace: bool,
        /// Set environment variables (KEY=VALUE, or KEY to take the host's value)
        #[arg(short, long = "env")]
        env: Vec<String>,
        /// Working directory inside the container
        #[arg(short, long)]
        workdir: Option<String>,
        /// Username or UID (format: <name|uid>[:<group|gid>])
        #[arg(short, long)]
        user: Option<String>,
        /// Allocate a pseudo-TTY
        #[arg(short, long)]
        tty: bool,
        /// Keep STDIN open (accepted; stdin is always connected)
        #[arg(short, long)]
        interactive: bool,
        /// Every capability
        #[arg(long)]
        privileged: bool,
        /// `docker cp`: stat, get or put the path given as the command
        #[arg(long, hide = true)]
        archive: Option<String>,
        /// Not in the container's job (it is frozen)
        #[arg(long, hide = true, requires = "archive")]
        apart: bool,
        /// The container id (its hostname), then the command
        #[arg(trailing_var_arg = true, num_args = 2.., required = true, value_names = ["CONTAINER", "COMMAND"])]
        container: Vec<String>,
    },
    /// Internal: continue a forked guest process from the snapshot on inherited HANDLE
    #[command(name = "__fork", hide = true)]
    Fork { handle: u64 },
}

/// Mount spec a forked child needs: [store root, image, container id, -v specs...].
fn mount_from_args(a: &[String], forked: bool) -> Result<engine_vfs::Overlay, String> {
    let [root, image, id, vols @ ..] = a else {
        return Err("bad mount args".into());
    };
    let store = Store::new(root).map_err(|e| e.to_string())?;
    let rec = load_image(&store, image).map_err(|e| e.to_string())?;
    let mount = if forked {
        mount_forked
    } else {
        mount_container
    };
    let mut ov = mount(&store, &rec, id).map_err(|e| e.to_string())?;
    for v in vols {
        match open_mount(&store, v)? {
            Mount::Host(m, _) => ov.add_mount(m),
            Mount::Volume(at, vol, ro) => {
                ov.add_volume(at, vol, ro)
                    .map_err(|e| format!("{v}: errno {e}"))?;
            }
        }
    }
    Ok(ov)
}

/// What a `-v` spec mounts.
enum Mount {
    /// A host directory, or a single file (true).
    Host(engine_vfs::hostfs::HostMount, bool),
    /// A directory made by `engine_vfs::create_volume`: a Linux filesystem.
    Volume(engine_vfs::overlay::Comps, engine_vfs::Overlay, bool),
}

/// Parses a `-v` spec; a missing host directory is created (like `docker -v`).
fn open_mount(store: &Store, spec: &str) -> Result<Mount, String> {
    let v = engine_vfs::hostfs::parse_volume(spec)?;
    let boxed = sandbox::active();
    if !boxed && !v.host.exists() {
        std::fs::create_dir_all(&v.host).map_err(|e| format!("{spec}: {e}"))?;
    }
    if let Some(ov) =
        engine_vfs::open_volume(store, &v.host, v.ro).map_err(|e| format!("volume {spec}: {e}"))?
    {
        return Ok(Mount::Volume(v.guest, ov, v.ro));
    }
    let (host, file) = if boxed {
        // resolved by the supervisor, which alone can reach it. Its broker refuses a helper
        // outside the container's job (`exec --apart`): the mount then fails on use
        let n = engine_vfs::hostfs::stat(&v.host).unwrap_or_default();
        (v.host, n.is_some_and(|n| n.inode.is_reg()))
    } else {
        let host = std::fs::canonicalize(&v.host).map_err(|e| format!("{spec}: {e}"))?;
        let file = host.is_file();
        (host, file)
    };
    let m = engine_vfs::hostfs::HostMount {
        at: v.guest,
        host,
        ro: v.ro,
    };
    Ok(Mount::Host(m, file))
}

/// `--tmpfs PATH[:OPTIONS]` as a `-v` spec: a volume made anew for this run.
/// shortcut: it lives on disk, until a program needs its speed.
fn make_tmpfs(dir: &std::path::Path, spec: &str, storage: u64) -> Result<String, String> {
    let (path, opts) = spec.split_once(':').unwrap_or((spec, ""));
    let mut mode = 0o1777;
    for o in opts.split(',') {
        if let Some(m) = o.strip_prefix("mode=") {
            mode = u32::from_str_radix(m, 8).map_err(|_| format!("--tmpfs {spec}: bad mode"))?;
        }
    }
    let ro = if opts.split(',').any(|o| o == "ro") {
        ":ro"
    } else {
        ""
    };
    let size = tmpfs_size(spec)?.unwrap_or(storage);
    engine_vfs::quota::set(dir, true, size)
        .and_then(|()| engine_vfs::create_volume(dir))
        .and_then(|()| engine_vfs::chmod_volume(dir, mode))
        .map_err(|e| format!("--tmpfs {spec}: {e}"))?;
    Ok(format!("{}:{path}{ro}", dir.display()))
}

/// The `size=` of a `--tmpfs` spec: bytes, with a suffix, or a share of the memory (50%).
fn tmpfs_size(spec: &str) -> Result<Option<u64>, String> {
    let opts = spec.split_once(':').map_or("", |s| s.1);
    let Some(size) = opts.split(',').find_map(|o| o.strip_prefix("size=")) else {
        return Ok(None);
    };
    match size.strip_suffix('%') {
        Some(p) => {
            let p: u64 = p.parse().map_err(|_| format!("--tmpfs {spec}: bad size"))?;
            Ok(Some(engine_syscalls::vfs::host_mem().0 / 100 * p))
        }
        None if size == "0" => Ok(Some(0)), // no limit
        None => parse_memory(size).map(Some),
    }
}

fn parse_storage(s: &str) -> Result<u64, String> {
    parse_memory(s.strip_prefix("size=").ok_or("only size= is supported")?)
}

/// Creates each mount point in the overlay (like Docker) and activates the mounts; with
/// `seed`, a new volume first gets the image's files at that path.
fn add_volumes(p: &mut Process, vols: &[String], seed: bool) -> Result<(), String> {
    for v in vols {
        let m = open_mount(&p.vfs.ov.store, v)?;
        let (at, file) = match &m {
            Mount::Host(m, file) => (&m.at, *file),
            Mount::Volume(at, ..) => (at, false),
        };
        let comps: Vec<&[u8]> = at.iter().map(|c| c.as_slice()).collect();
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
                    .create_file(&parent, name, 0o644, 0, (0, 0))
                    .map_err(|e| format!("{v}: errno {e}"))?;
            }
        } else {
            p.ensure_dir(&comps, 0o755)
                .map_err(|e| format!("{v}: mkdir: errno {e}"))?;
        }
        // nothing shares it before the program runs
        let ov = &mut std::sync::Arc::get_mut(&mut p.vfs)
            .ok_or("mounts come before the start")?
            .ov;
        match m {
            Mount::Host(m, _) => ov.add_mount(m),
            Mount::Volume(at, vol, ro) => {
                let err = |e| format!("{v}: errno {e}");
                if seed && vol.is_empty_volume().map_err(err)? {
                    // the supervisor lets us write to an empty one, also with `ro`
                    let host = engine_vfs::hostfs::parse_volume(v)?.host;
                    if let Ok(Some(vol)) = engine_vfs::open_volume(&ov.store, &host, false) {
                        ov.seed_volume(&at, &vol).map_err(err)?;
                    }
                }
                ov.add_volume(at, vol, ro).map_err(err)?;
            }
        }
    }
    Ok(())
}

/// The network options of `run`.
struct Network {
    mode: Option<String>,
    ip: Option<std::net::Ipv4Addr>,
    publish: Vec<publish::Port>,
    add_host: Vec<String>,
    dns: Vec<String>,
    hostname: Option<String>,
}

impl Network {
    /// Joins this process to the network and publishes the ports. Returns the value
    /// `winlinux exec` configures itself with (None = host network).
    fn join(&self, store: &Store, other: &Value) -> Result<Option<String>, String> {
        use engine_syscalls::bridge;
        let default = if self.publish.is_empty() && self.ip.is_none() {
            "host"
        } else {
            "bridge"
        };
        let none = match self.mode.as_deref().unwrap_or(default) {
            "host" => return Ok(None), // -p has no effect, as in docker
            "bridge" => "",
            "none" => "none:",
            m => {
                // `container:ID`: the address and ports of a running container
                let Some(id) = m.strip_prefix("container:") else {
                    return Err(format!("network {m} not found"));
                };
                let net = if sandbox::active() {
                    other.as_str().map(String::from) // its directory is closed to us
                } else {
                    network_of(store, id)?
                };
                net.as_deref().map(bridge::configure).transpose()?;
                return Ok(net);
            }
        };
        let ip = match self.ip {
            Some(ip) if bridge::claim(ip) => ip,
            Some(ip) => return Err(format!("address {ip} is already in use")),
            None => bridge::allocate().ok_or("no free container address")?,
        };
        let v = format!("{none}{ip}");
        bridge::configure(&v)?;
        let to = bridge::net().ok_or("network setup failed")?.host_ip();
        publish::start(&self.publish, to)?;
        Ok(Some(v))
    }

    /// /etc/hosts, as Docker writes it.
    fn hosts(&self, host: &str) -> Result<String, String> {
        let net = engine_syscalls::bridge::net();
        let mut s = "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n".to_string();
        for h in &self.add_host {
            let (name, ip) = h
                .split_once([':', '='])
                .ok_or_else(|| format!("bad format for add-host: {h}"))?;
            let ip = match (ip, net) {
                ("host-gateway", Some(n)) => n.gateway().to_string(),
                ("host-gateway", None) => "127.0.0.1".into(),
                _ => ip.to_string(),
            };
            s += &format!("{ip}\t{name}\n");
        }
        s += &match net {
            Some(n) => format!("{}\t{host}\n", n.ip),
            None => format!("127.0.1.1\t{host}\n"),
        };
        Ok(s)
    }
}

/// The network of the running container `id`, for `bridge::configure`.
fn network_of(store: &Store, id: &str) -> Result<Option<String>, String> {
    let f = store.container_dir(id).join("run.json");
    let spec = std::fs::read(&f).map_err(|_| format!("No such container: {id}"))?;
    let spec: Value = serde_json::from_slice(&spec).map_err(|e| e.to_string())?;
    Ok(spec["net"].as_str().map(String::from))
}

fn set_hostname(name: &str) {
    // SAFETY: SetEnvironmentVariableW is thread-safe; nothing here reads the C environment.
    unsafe { std::env::set_var(engine_syscalls::procfs::UTS_ENV, name) };
}

#[derive(Clone, Copy, Default)]
struct Limits {
    memory: Option<u64>,
    cpus: Option<f64>,
    pids: Option<u32>,
    storage: Option<u64>,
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

/// Puts this process in the job of the running container `id` (its limits, and it
/// dies with the container's init); false if the container does not run.
fn join_job(id: &str) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    const JOB_OBJECT_ASSIGN_PROCESS: u32 = 1; // not in windows-sys
    // SAFETY: opens, uses and closes a named job; closing it again keeps init's
    // handle the last one, so kill-on-close still follows init.
    unsafe {
        let job = OpenJobObjectW(
            JOB_OBJECT_ASSIGN_PROCESS,
            0,
            engine_vfs::job::name(id).as_ptr(),
        );
        if job.is_null() {
            return false;
        }
        let ok = AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
        CloseHandle(job);
        ok
    }
}

/// The container's kill-on-close job, with the `--memory/--cpus/--pids-limit` limits:
/// whatever is left of the container dies when the holder of the handle (its supervisor,
/// or init without one) exits, as in docker.
fn create_job(id: &str, lim: Limits) -> std::io::Result<Owned> {
    use windows_sys::Win32::System::JobObjects::*;
    // SAFETY: plain Win32 calls on a job we create.
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), engine_vfs::job::name(id).as_ptr());
        let e = std::io::Error::last_os_error();
        if job.is_null() {
            return Err(e);
        }
        let job = Owned(job);
        if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS as i32) {
            // somebody else's: its limits would not be ours
            return Err(std::io::Error::other("the container's job exists already"));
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
        if SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &info as *const _ as _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if let Some(c) = lim.cpus {
            let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            let mut r: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
            r.ControlFlags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            r.Anonymous.CpuRate = ((c / ncpu * 10000.0).round() as u32).clamp(1, 10000);
            SetInformationJobObject(
                job.0,
                JobObjectCpuRateControlInformation,
                &r as *const _ as _,
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            );
        }
        Ok(job)
    }
}

/// Without a supervisor: puts this process (and so every forked child) in the job.
fn contain_children(id: &str, lim: Limits) {
    use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    match create_job(id, lim) {
        // SAFETY: valid handles; the job's is leaked so that it lives as long as we do.
        Ok(j) if unsafe { AssignProcessToJobObject(j.0, GetCurrentProcess()) } != 0 => {
            std::mem::forget(j)
        }
        _ => eprintln!("winlinux: warning: cannot create container job; children may outlive init"),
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

/// The strings of a JSON array.
fn strs(v: &Value) -> Vec<String> {
    let a = v.as_array().map(Vec::as_slice).unwrap_or_default();
    a.iter()
        .filter_map(|s| s.as_str().map(String::from))
        .collect()
}

/// Prepares `p` to run `cmd` with the container config `spec` (run.json) plus the
/// `-e` values `env`: user, environment, working directory, PATH lookup, exec.
fn launch(
    p: Process,
    spec: &Value,
    env: &[String],
    cmd: &[String],
    tty: bool,
    init: bool,
) -> Result<(Process, Box<engine_syscalls::ThreadCtx>), String> {
    let host = engine_syscalls::procfs::uts_name(&p.hostname);
    let host = String::from_utf8_lossy(&host);
    let read = |path: &str| -> Option<String> {
        match p.lookup(-100, path.as_bytes(), true) {
            Ok(engine_syscalls::vfs::Target::Ov { node, .. }) => p
                .vfs
                .ov
                .read_data(&node)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        }
    };
    let xu = runcfg::resolve_user(
        spec["user"].as_str().unwrap_or(""),
        read("/etc/passwd").as_deref(),
        read("/etc/group").as_deref(),
    )?;
    let envs = runcfg::build_env(
        &strs(&spec["env"]),
        env,
        |k| std::env::var(k).ok(),
        &host,
        tty,
        &xu.home,
    );
    let wd = spec["workdir"]
        .as_str()
        .filter(|w| !w.is_empty())
        .unwrap_or("/");
    if !wd.starts_with('/') {
        return Err(format!(
            "the working directory '{wd}' is invalid, it needs to be an absolute path"
        ));
    }
    // Like Docker: a missing working directory is created (root-owned, 0755).
    if init && p.set_cwd(wd.as_bytes()) == Err(engine_abi::errno::ENOENT) {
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
        let caps = spec["caps"].as_u64();
        let caps = caps.unwrap_or(engine_syscalls::DOCKER_CAPS);
        // `exec --privileged`: every capability, under the container's seccomp profile
        let own = match spec["privileged"] == true {
            true => runcfg::cap_set(&[], &[], true)?,
            false => caps,
        };
        c.caps = engine_syscalls::Caps::of(own);
        c.caps.nnp = spec["nnp"] == true;
        match spec["seccomp"].as_str() {
            Some(profile) => engine_syscalls::seccomp::confine_custom(profile, caps)?,
            None if spec["confined"] != false => engine_syscalls::seccomp::confine(caps),
            None => {}
        }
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
    if tty && (!init || !engine_syscalls::tty::on_console()) {
        engine_syscalls::relay::start(&p)
            .map_err(|e| format!("cannot allocate a pty: errno {e}"))?;
    }
    let argv = cmd.iter().map(|a| a.as_bytes().to_vec()).collect();
    let envp = envs.iter().map(|e| e.as_bytes().to_vec()).collect();
    let ctx = p
        .exec(exe.as_bytes(), argv, envp)
        .map_err(|e| format!("exec {exe}: errno {e}"))?;
    Ok((p, ctx))
}

fn valid_id(cid: &str) -> bool {
    !cid.is_empty() && cid.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Random: by the clock, two containers that start together could get the same one.
fn new_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let r = std::hash::RandomState::new().build_hasher().finish();
    format!("{:012x}", r & 0xffff_ffff_ffff)
}

/// `docker exec`: runs a command in the running container `cid`.
fn exec_container(
    store: &Store,
    cid: &str,
    cmd: &[String],
    env: &[String],
    workdir: Option<String>,
    (user, privileged): (Option<String>, bool),
    tty: bool,
    strace: bool,
    (archive, apart): (Option<String>, bool),
) -> Result<i32, String> {
    if sandbox::wanted() {
        return supervise::exec(store, cid, env, apart);
    }
    if !sandbox::active() && !apart && !(valid_id(cid) && join_job(cid)) {
        return Err(format!("container {cid} is not running"));
    }
    let f = store.container_dir(cid).join("run.json");
    let mut spec: Value =
        serde_json::from_slice(&std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?)
            .map_err(|e| format!("{}: {e}", f.display()))?;
    for (k, v) in [("workdir", workdir), ("user", user)] {
        if let Some(v) = v {
            spec[k] = v.into();
        }
    }
    spec["privileged"] = privileged.into();
    if let Some(n) = spec["net"].as_str() {
        engine_syscalls::bridge::configure(n)?;
    }
    set_hostname(spec["hostname"].as_str().unwrap_or(cid));
    let args = strs(&spec["mount_args"]);
    let mut p = Process::new(mount_from_args(&args, false)?, cid, strace)?;
    p.mount_args = args;
    p.pid = std::process::id();
    if let Some(op) = &archive {
        return Ok(copy(&p, op, &cmd[0]));
    }
    engine_syscalls::tty::save_console();
    let (p, ctx) = launch(p, &spec, env, cmd, tty, false)
        .inspect_err(|_| engine_syscalls::tty::restore_console())?;
    Ok(finish(p, ctx))
}

/// `--archive`: the helper of `docker cp`, in place of a program. Its first line on stdout
/// says what `path` is; `get` goes on with a tar, `put` reads one from stdin.
fn copy(p: &Process, op: &str, path: &str) -> i32 {
    use engine_vfs::archive::{self, Fail};
    use std::io::Write;
    use std::os::windows::io::AsHandle;
    let ov = &p.vfs.ov;
    let run = || -> Result<(), Fail> {
        if op == "put" {
            let stdin = std::io::stdin().as_handle().try_clone_to_owned()?;
            let tar = engine_vfs::registry::decompress(stdin.into())?;
            return archive::read_tar(ov, path, tar);
        }
        let src = archive::source(ov, path)?;
        let s = &src.stat;
        let line = json!({"name": String::from_utf8_lossy(&s.name), "size": s.size,
            "mode": s.mode, "mtime": s.mtime, "link": String::from_utf8_lossy(&s.link)});
        let mut out = std::io::BufWriter::with_capacity(1 << 18, std::io::stdout().lock());
        writeln!(out, "{line}")?;
        if op == "get" {
            archive::write_tar(ov, src, &mut out)?;
        }
        Ok(out.flush()?)
    };
    run().map_or_else(
        |e| {
            eprintln!("winlinux: {e}");
            e.code()
        },
        |()| 0,
    )
}

/// Runs the prepared process to its end; the docker-style exit status.
fn finish(p: Process, ctx: Box<engine_syscalls::ThreadCtx>) -> i32 {
    let p = std::sync::Arc::new(p);
    let code = p.run(ctx).docker_code();
    engine_syscalls::relay::drain();
    engine_syscalls::tty::restore_console();
    code
}

/// The custom seccomp profile: from the supervisor, else from the file.
fn profile_text(given: &Value, file: Option<&str>) -> Result<Option<String>, String> {
    match file {
        Some(f) if given.is_null() => read_profile(f.as_ref()).map(Some),
        Some(_) => Ok(given["seccomp"].as_str().map(String::from)),
        None => Ok(None),
    }
}

fn read_profile(file: &std::path::Path) -> Result<String, String> {
    std::fs::read_to_string(file)
        .map_err(|e| format!("opening seccomp profile ({}) failed: {e}", file.display()))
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
    mut host_elf: Option<std::path::PathBuf>,
    strace: bool,
    keep: bool,
    mut volumes: Vec<String>,
    tmpfs: Vec<String>,
    limits: Limits,
    cid: Option<String>,
    nw: Network,
    (caps, security): (u64, runcfg::Security),
    archive: Option<String>,
) -> Result<i32, String> {
    let rec = load_image(store, image).map_err(|e| e.to_string())?;
    if !sandbox::active() {
        engine_vfs::upgrade(store, &rec);
    }
    if sandbox::wanted() {
        return supervise::run(
            store,
            supervise::Run {
                env,
                volumes,
                tmpfs,
                host_elf,
                network: nw.mode,
                limits,
                keep,
                cid,
                seccomp: security.profile.map(Into::into),
            },
        );
    }
    let cfg = &rec["config"]["config"];
    let mut given = Value::Null; // by the supervisor
    let mut owner = None;
    let id = match sandbox::cid() {
        Some(id) => {
            given = engine_vfs::broker::settings().map_err(|e| format!("supervisor: errno {e}"))?;
            volumes = strs(&given["volumes"]);
            host_elf = given["host_elf"].as_str().map(Into::into);
            id.to_string()
        }
        None => {
            let id = cid.unwrap_or_else(new_id);
            owner = Some(claim(store, &id, keep)?);
            contain_children(&id, limits);
            id
        }
    };
    let dir = store.container_dir(&id);
    match limits.storage {
        Some(n) => engine_vfs::quota::set(&dir, false, n).map_err(|e| e.to_string())?,
        None => engine_vfs::quota::clear(&dir),
    }
    let _ = std::fs::remove_file(dir.join(engine_syscalls::cgroup::OOM_FILE)); // of the previous run
    let ov = mount_container(store, &rec, &id).map_err(|e| format!("mount {image}: {e}"))?;
    let net = nw.join(store, &given["net"])?;
    let host = nw.hostname.clone().unwrap_or_else(|| id.clone());
    set_hostname(&host);
    let mut p = Process::new(ov, &id, strace)?;
    p.mount_args = vec![
        store.root.to_string_lossy().into_owned(),
        image.to_string(),
        id.clone(),
    ];
    let tmp = store.container_dir(&id).join("tmpfs");
    let _ = std::fs::remove_dir_all(&tmp); // of the previous run
    let tmpfs = tmpfs.iter().enumerate();
    let tmpfs = tmpfs
        .map(|(k, t)| make_tmpfs(&tmp.join(k.to_string()), t, limits.storage.unwrap_or(0)))
        .collect::<Result<Vec<_>, _>>()?;
    p.mount_args.extend(volumes.iter().chain(&tmpfs).cloned());
    add_volumes(&mut p, &volumes, true)?;
    add_volumes(&mut p, &tmpfs, false)?;
    // The daemon gives each `VOLUME` of the image a volume; without it they are in the container
    // itself, where the image may have no such directory.
    for at in cfg["Volumes"]
        .as_object()
        .into_iter()
        .flat_map(|v| v.keys())
    {
        let comps = at.split('/').filter(|c| !c.is_empty()).map(str::as_bytes);
        p.ensure_dir(&comps.collect::<Vec<_>>(), 0o755)
            .map_err(|e| format!("volume {at}: mkdir: errno {e}"))?;
    }
    if let Some(h) = &host_elf {
        let data = std::fs::read(h).map_err(|e| format!("{}: {e}", h.display()))?;
        let name = h.file_name().unwrap().to_string_lossy().into_owned();
        let node = p
            .vfs
            .create_file(&[], name.as_bytes(), 0o755, 0, (0, 0))
            .map_err(|e| format!("copy {name}: errno {e}"))?;
        let to = p
            .vfs
            .ov
            .spill(&node)
            .map_err(|e| format!("copy {name}: errno {e}"))?;
        std::fs::write(to, data).map_err(|e| e.to_string())?;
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
    // Like Docker: generated resolv.conf / hosts / hostname (host network namespace), and the
    // empty file by which programs know that they are in a container.
    let mut dns = nw.dns.clone();
    if dns.is_empty() {
        dns = match given.get("dns") {
            Some(d) => strs(d),
            None => engine_syscalls::net::host_dns(),
        };
    }
    if dns.is_empty() {
        dns = vec!["8.8.8.8".into(), "8.8.4.4".into()]; // Docker's fallback
    }
    let resolv: String = dns.iter().map(|d| format!("nameserver {d}\n")).collect();
    let hosts = nw.hosts(&host)?;
    for (path, data) in [
        ("/.dockerenv", String::new()),
        ("/etc/resolv.conf", resolv),
        ("/etc/hosts", hosts),
        ("/etc/hostname", format!("{host}\n")),
    ] {
        if let Err(e) = p.put_file(path.as_bytes(), data.as_bytes()) {
            eprintln!("winlinux: warning: cannot write {path}: errno {e}");
        }
    }
    if let Err(e) = p.ensure_dir(&[b"dev", b"shm"], 0o1777) {
        eprintln!("winlinux: warning: cannot create /dev/shm: errno {e}");
    }
    let spec = json!({
        "mount_args": p.mount_args,
        "net": net,
        "hostname": host,
        "env": runcfg::env_base(&strs(&cfg["Env"]), &env, |k| std::env::var(k).ok()),
        "workdir": workdir
            .or_else(|| cfg["WorkingDir"].as_str().map(String::from))
            .unwrap_or_default(),
        "user": user.unwrap_or_else(|| cfg["User"].as_str().unwrap_or("").to_string()),
        "caps": caps,
        "confined": security.confined,
        "seccomp": profile_text(&given, security.profile.as_deref())?,
        "nnp": security.no_new_privileges,
    });
    // `winlinux exec` joins the container from this
    std::fs::write(store.container_dir(&id).join("run.json"), spec.to_string())
        .map_err(|e| format!("run.json: {e}"))?;
    let code = match &archive {
        Some(op) => copy(&p, op, &cmd[0]),
        None => {
            engine_syscalls::tty::save_console();
            let (p, ctx) = launch(p, &spec, &[], &cmd, tty, true)
                .inspect_err(|_| engine_syscalls::tty::restore_console())?;
            finish(p, ctx)
        }
    };
    if let Some(o) = owner {
        drop(o); // the unshared lock file would block the delete
        if !keep {
            let _ = std::fs::remove_dir_all(store.container_dir(&id));
        }
    }
    Ok(code)
}

/// Marks the container as in use (see `claim_container`) and cleans up after others.
fn claim(store: &Store, id: &str, keep: bool) -> Result<engine_vfs::store::Claimed, String> {
    let owner = store
        .claim_container(id, keep)
        .map_err(|e| format!("claim container {id}: {e}"))?;
    // Leftovers of killed runs (no --rm cleanup happened); off the start path.
    let s = store.clone();
    std::thread::spawn(move || s.sweep_containers(std::time::Duration::from_secs(60)));
    Ok(owner)
}

fn run(cli: Cli) -> Result<(), String> {
    let store = Store::open_default().map_err(|e| e.to_string())?;
    if std::env::var_os("WINLINUX_NO_PLAN_CACHE").is_none() {
        let _ = engine_cpu::plan::CACHE_DIR.set(store.root.join("plans"));
        if sandbox::active() {
            let _ = engine_cpu::plan::ASK.set(engine_vfs::broker::plan);
            let _ = engine_cpu::prepared::SHELF.set(engine_syscalls::shm::SHELF);
        }
    }
    match cli.cmd {
        Cmd::Pull { platform, image } => {
            let image = engine_vfs::registry::on_platform(&image, platform.as_deref())?;
            let rec = engine_vfs::registry::pull(
                &store,
                &image,
                engine_vfs::creds::Auth::stored,
                &mut |m| eprintln!("{m}"),
            )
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
        Cmd::Prune => match engine_vfs::gc::collect_blobs(&store).map_err(|e| e.to_string())? {
            Some(f) => println!("deleted {} files, {} MB", f.files, f.bytes >> 20),
            None => return Err("a container, pull or build is running; try again later".into()),
        },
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
            let exit = engine_syscalls::fork::child_main(handle, |a| mount_from_args(a, true))?;
            std::process::exit(exit.win_code() as i32);
        }
        Cmd::Run {
            platform,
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
            mut tmpfs,
            shm_size,
            storage_opt,
            memory,
            cpus,
            pids_limit,
            network,
            ip,
            publish,
            add_host,
            dns,
            hostname,
            cap_add,
            cap_drop,
            privileged,
            security_opt,
            cid,
            archive,
            image,
        } => {
            let (image, cmd) = (
                &engine_vfs::registry::on_platform(&image[0], platform.as_deref())?,
                image[1..].to_vec(),
            );
            if memory.is_some_and(|m| m < 6 << 20) {
                return Err("minimum memory limit allowed is 6MB".into());
            }
            let caps = runcfg::cap_set(&cap_add, &cap_drop, privileged)?;
            let security = runcfg::security(&security_opt, privileged)?;
            // as Docker: a mount of the user's own at /dev/shm wins
            let own = |v: &String| v.ends_with(":/dev/shm") || v.contains(":/dev/shm:");
            let own_tmpfs = |t: &String| t == "/dev/shm" || t.starts_with("/dev/shm:");
            if let Some(n) =
                shm_size.filter(|_| !volume.iter().any(own) && !tmpfs.iter().any(own_tmpfs))
            {
                tmpfs.push(format!("/dev/shm:size={n}"));
            }
            let limits = Limits {
                storage: storage_opt,
                memory,
                cpus,
                pids: pids_limit
                    .filter(|&p| p > 0)
                    .map(|p| p.min(u32::MAX as i64) as u32),
            };
            let nw = Network {
                mode: network,
                ip,
                publish: publish.concat(),
                add_host,
                dns,
                hostname,
            };
            let code = run_container(
                &store,
                image,
                cmd,
                env,
                workdir,
                user,
                entrypoint,
                tty,
                host_elf,
                strace,
                keep,
                volume,
                tmpfs,
                limits,
                cid,
                nw,
                (caps, security),
                archive,
            )
            .unwrap_or_else(fail_code);
            use std::io::Write;
            let _ = std::io::stdout().flush();
            std::process::exit(code);
        }
        Cmd::Exec {
            strace,
            env,
            workdir,
            user,
            tty,
            interactive: _,
            privileged,
            archive,
            apart,
            container,
        } => {
            let (container, cmd) = (&container[0], &container[1..]);
            let who = (user, privileged);
            let cp = (archive, apart);
            let code = exec_container(&store, container, cmd, &env, workdir, who, tty, strace, cp)
                .unwrap_or_else(fail_code);
            std::process::exit(code);
        }
    }
    Ok(())
}

/// Reports a failed `run`/`exec` and returns docker's exit status for it: 127 command
/// not found, 126 not executable, 125 setup error.
fn fail_code(e: String) -> i32 {
    eprintln!("winlinux: {e}");
    let exec = e.starts_with("exec ");
    if e.contains("not found in $PATH") || exec && e.ends_with(": errno 2") {
        127
    } else if exec && e.ends_with(": errno 13") {
        126
    } else {
        125
    }
}

fn main() -> ExitCode {
    crash::install();
    if sandbox::active()
        && let Err(e) = sandbox::enter()
    {
        eprintln!("winlinux: {e}");
        return ExitCode::from(125);
    }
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
    fn sizes_of_filesystems() {
        assert_eq!(tmpfs_size("/x"), Ok(None));
        assert_eq!(tmpfs_size("/x:ro,mode=700"), Ok(None));
        assert_eq!(tmpfs_size("/x:mode=700,size=1m"), Ok(Some(1 << 20)));
        assert_eq!(tmpfs_size("/x:size=0"), Ok(Some(0)));
        assert!(tmpfs_size("/x:size=50%").unwrap().unwrap() > 100 << 20);
        assert!(tmpfs_size("/x:size=much").is_err());
        assert_eq!(parse_storage("size=10G"), Ok(10 << 30));
        assert!(parse_storage("10G").is_err());
    }

    #[test]
    fn cpus() {
        assert_eq!(parse_cpus("1.5"), Ok(1.5));
        assert!(
            parse_cpus("0").is_err() && parse_cpus("-1").is_err() && parse_cpus("abc").is_err()
        );
    }
}
