//! Linux syscall personality on top of engine-cpu (execution) and engine-vfs (rootfs).
//! One `Process` = one container init process (fork/threads arrive in S3).
pub mod fork;
pub mod guest;
pub mod pipe;
pub mod sys;
pub mod vfs;

use engine_abi::KSigaction;
use engine_abi::errno::*;
use engine_cpu::elf::{brk_base_after, build_stack, load_elf};
use engine_cpu::{CpuBackend, CpuStopReason, GuestMemory, NativeRewriterBackend, ThreadCtx};
use engine_vfs::Overlay;
use engine_vfs::overlay::Comps;
use std::sync::Mutex;
use std::sync::atomic::AtomicU32;
use vfs::{FdTable, FileKind, OpenFile, ProcInfo, Stdio, Target, VNode, Vfs, join};

pub type R<T> = Result<T, i32>;

pub struct Signals {
    pub actions: [KSigaction; 65],
    pub mask: u64,
}

pub struct Process {
    pub mem: GuestMemory,
    pub cpu: Box<dyn CpuBackend>,
    pub vfs: Vfs,
    pub fds: Mutex<FdTable>,
    pub cwd: Mutex<Comps>,
    pub exe: Mutex<Vec<u8>>,
    pub cmdline: Mutex<Vec<u8>>,
    pub comm: Mutex<Vec<u8>>,
    pub umask: AtomicU32,
    pub sig: Mutex<Signals>,
    pub hostname: Vec<u8>,
    pub strace: bool,
    pub start: std::time::Instant,
    /// Linux pid: 1 for the container's init, else the Windows pid of this process.
    pub pid: u32,
    pub ppid: u32,
    pub children: Mutex<std::collections::BTreeMap<u32, std::process::Child>>,
    /// Opaque strings a forked child needs to re-mount the same rootfs (set by the CLI).
    pub mount_args: Vec<String>,
}

/// How the guest process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

impl Exit {
    /// `docker run` convention: 128 + signal.
    pub fn docker_code(self) -> i32 {
        match self {
            Exit::Code(c) => c & 0xff,
            Exit::Signal(s) => 128 + s,
        }
    }
    /// Exit code of a forked winlinux child process (decoded by fork::wait_status).
    pub fn win_code(self) -> u32 {
        match self {
            Exit::Code(c) => (c & 0xff) as u32,
            Exit::Signal(s) => fork::SIGNALED | s as u32,
        }
    }
}

/// What the run loop does after a syscall.
pub enum Flow {
    Ret(u64),
    Exit(i32),
    Killed(i32),
    Exec(Box<ThreadCtx>),
}

impl Process {
    pub fn new(ov: Overlay, hostname: &str, strace: bool) -> Result<Process, String> {
        if !engine_cpu::cpu::has_fsgsbase() {
            return Err("CPU/OS does not expose FSGSBASE (rdfsbase/wrfsbase)".into());
        }
        let mut fds = FdTable::default();
        for (i, s) in [Stdio::In, Stdio::Out, Stdio::Err].into_iter().enumerate() {
            let flags = if i == 0 {
                engine_abi::flags::O_RDONLY
            } else {
                engine_abi::flags::O_WRONLY
            };
            fds.insert(OpenFile::new(FileKind::Stdio(s), flags), false)
                .unwrap();
        }
        Ok(Process {
            mem: GuestMemory::new()?,
            cpu: Box::new(NativeRewriterBackend),
            vfs: Vfs { ov },
            fds: Mutex::new(fds),
            cwd: Mutex::new(Vec::new()),
            exe: Mutex::new(Vec::new()),
            cmdline: Mutex::new(Vec::new()),
            comm: Mutex::new(Vec::new()),
            umask: AtomicU32::new(0o022),
            sig: Mutex::new(Signals {
                actions: [KSigaction::default(); 65],
                mask: 0,
            }),
            hostname: hostname.as_bytes().to_vec(),
            strace,
            start: std::time::Instant::now(),
            pid: 1,
            ppid: 0,
            children: Mutex::new(Default::default()),
            mount_args: Vec::new(),
        })
    }

    pub fn set_cwd(&self, path: &[u8]) -> R<()> {
        match self.lookup(engine_abi::flags::AT_FDCWD, path, true)? {
            Target::Ov { comps, node } if node.inode.is_dir() => *self.cwd.lock().unwrap() = comps,
            Target::Virt {
                path,
                node: VNode::Dir(_),
            } => *self.cwd.lock().unwrap() = engine_vfs::overlay::split(&path).collect(),
            Target::OvMissing { .. } => return Err(ENOENT),
            _ => return Err(ENOTDIR),
        }
        Ok(())
    }

    pub fn proc_info(&self) -> ProcInfo {
        let fd_paths = {
            let t = self.fds.lock().unwrap();
            t.fds
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.as_ref().map(|e| (i as i32, self.file_path(&e.file))))
                .collect()
        };
        let mut maps = String::new();
        for (s, v) in self.mem.vmas() {
            let p = |b: u32, c: char| if v.prot & b != 0 { c } else { '-' };
            maps += &format!(
                "{s:x}-{:x} {}{}{}p 00000000 00:00 0 {}\n",
                v.end,
                p(1, 'r'),
                p(2, 'w'),
                p(4, 'x'),
                v.name
            );
        }
        ProcInfo {
            exe: self.exe.lock().unwrap().clone(),
            cmdline: self.cmdline.lock().unwrap().clone(),
            fd_paths,
            maps,
            cwd: join(&self.cwd.lock().unwrap()),
        }
    }

    /// Path of an open file as /proc/self/fd shows it.
    pub fn file_path(&self, f: &OpenFile) -> Vec<u8> {
        match &f.kind {
            FileKind::Host { comps, .. }
            | FileKind::Empty { comps, .. }
            | FileKind::Dir { comps, .. } => join(comps),
            FileKind::Mem { path, .. } => path.clone(),
            FileKind::Dev(d) => format!("/dev/{}", format!("{d:?}").to_lowercase()).into_bytes(),
            FileKind::Stdio(_) if f.is_tty() => b"/dev/pts/0".to_vec(),
            FileKind::Stdio(s) => format!("pipe:[{}]", *s as u32 + 1).into_bytes(),
            FileKind::Pipe(h) => format!("pipe:[{}]", h.raw()).into_bytes(),
        }
    }

    /// Resolves `path` relative to `dirfd` (AT_FDCWD = cwd).
    pub fn lookup(&self, dirfd: i32, path: &[u8], follow: bool) -> R<Target> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let base = if path[0] == b'/' {
            Vec::new()
        } else if dirfd == engine_abi::flags::AT_FDCWD {
            self.cwd.lock().unwrap().clone()
        } else {
            let f = self.fds.lock().unwrap().get(dirfd)?;
            match &f.kind {
                FileKind::Dir { comps, .. } => comps.clone(),
                _ => return Err(ENOTDIR),
            }
        };
        self.vfs.resolve(&base, path, follow, &|| self.proc_info())
    }

    fn read_whole(&self, path: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
        match self.lookup(engine_abi::flags::AT_FDCWD, path, true)? {
            Target::Ov { comps, node } => {
                if node.inode.is_dir() {
                    return Err(EACCES);
                }
                if !node.inode.is_reg() || node.inode.mode & 0o111 == 0 {
                    return Err(EACCES);
                }
                let data = match self.vfs.ov.data_path(&node) {
                    Some(p) => std::fs::read(p).map_err(|e| engine_vfs::overlay::io_errno(&e))?,
                    None => Vec::new(),
                };
                Ok((data, join(&comps)))
            }
            Target::OvMissing { .. } => Err(ENOENT),
            Target::Virt { .. } => Err(EACCES),
        }
    }

    /// execve: replaces the process image. Errors before the point of no return
    /// leave the old image intact.
    pub fn exec(
        &self,
        path: &[u8],
        mut argv: Vec<Vec<u8>>,
        envp: Vec<Vec<u8>>,
    ) -> R<Box<ThreadCtx>> {
        let mut path = path.to_vec();
        let mut data;
        let mut canon;
        let mut depth = 0;
        loop {
            (data, canon) = self.read_whole(&path)?;
            if !data.starts_with(b"#!") {
                break;
            }
            depth += 1;
            if depth > 4 {
                return Err(ELOOP);
            }
            let line_end = data
                .iter()
                .position(|&c| c == b'\n')
                .unwrap_or(data.len())
                .min(256);
            let line = data[2..line_end].trim_ascii();
            let (interp, arg) = match line.iter().position(|c| c.is_ascii_whitespace()) {
                Some(i) => (&line[..i], Some(line[i..].trim_ascii())),
                None => (line, None),
            };
            if interp.is_empty() {
                return Err(ENOEXEC);
            }
            let mut na = vec![interp.to_vec()];
            na.extend(arg.filter(|a| !a.is_empty()).map(|a| a.to_vec()));
            na.push(path.clone());
            na.extend(argv.into_iter().skip(1));
            argv = na;
            path = interp.to_vec();
        }
        if !data.starts_with(b"\x7fELF") {
            return Err(ENOEXEC);
        }
        let interp_data = match goblin::elf::Elf::parse(&data)
            .ok()
            .and_then(|e| e.interpreter.map(|s| s.as_bytes().to_vec()))
        {
            Some(ip) => Some(self.read_whole(&ip)?.0),
            None => None,
        };
        // Point of no return: tear down the old image.
        for (s, v) in self.mem.vmas() {
            let _ = self.mem.unmap(s, v.end - s);
            self.cpu.on_code_invalidate(s, v.end - s);
        }
        let main = load_elf(&self.mem, &*self.cpu, &data, true)?;
        let interp = match &interp_data {
            Some(d) => Some(load_elf(&self.mem, &*self.cpu, d, false)?),
            None => None,
        };
        self.mem.set_brk_base(brk_base_after(&self.mem, main.hi));
        let rsp = build_stack(&self.mem, &argv, &envp, &path, &main, interp.as_ref())?;
        {
            let mut t = self.fds.lock().unwrap();
            for e in t.fds.iter_mut() {
                if e.as_ref().is_some_and(|e| e.cloexec) {
                    *e = None;
                }
            }
        }
        {
            let mut s = self.sig.lock().unwrap();
            for a in s.actions.iter_mut() {
                if a.handler > 1 {
                    *a = KSigaction::default();
                }
            }
        }
        *self.exe.lock().unwrap() = canon;
        *self.cmdline.lock().unwrap() = argv
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        *self.comm.lock().unwrap() = path
            .rsplit(|&c| c == b'/')
            .next()
            .unwrap_or(&[])
            .iter()
            .take(15)
            .copied()
            .collect();
        let mut ctx = ThreadCtx::new();
        ctx.regs.rsp = rsp;
        ctx.regs.rip = interp.as_ref().unwrap_or(&main).entry;
        Ok(ctx)
    }

    /// Runs the guest until it exits; returns the container exit status.
    pub fn run(&self, mut ctx: Box<ThreadCtx>) -> Exit {
        loop {
            match self.cpu.run_thread(&mut ctx) {
                CpuStopReason::Syscall { nr, args } => {
                    match sys::dispatch(self, &mut ctx, nr, args) {
                        Flow::Ret(v) => {
                            ctx.regs.rax = v;
                            ctx.regs.r11 = ctx.regs.rflags;
                        }
                        Flow::Exit(code) => return Exit::Code(code),
                        Flow::Killed(sig) => return Exit::Signal(sig),
                        Flow::Exec(new) => ctx = new,
                    }
                }
                CpuStopReason::Fault {
                    code,
                    addr,
                    access,
                    rip,
                } => {
                    let vma = |a: u64| {
                        self.mem
                            .vma_at(a)
                            .map(|(s, v)| format!("{} +{:#x}", v.name, a - s))
                            .unwrap_or_else(|| "unmapped".into())
                    };
                    eprintln!(
                        "winlinux: guest fault {code:#x} ({}) addr {addr:#x} [{}] at rip {rip:#x} [{}]",
                        ["read", "write", "?", "?", "?", "?", "?", "?", "exec"]
                            .get(access as usize)
                            .unwrap_or(&"?"),
                        vma(addr),
                        vma(rip)
                    );
                    return Exit::Signal(11);
                }
            }
        }
    }
}
