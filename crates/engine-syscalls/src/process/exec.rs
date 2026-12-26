//! execve: loads a program and replaces the image.
use crate::vfs::{self, FdTable, Target, join};
use crate::{EPOCH, Process, R, TID, guest, memory, signal, strace, sysvshm, timing};
use engine_abi::KSigaction;
use engine_abi::errno::*;
use engine_abi::flags::{AT_EGID, AT_EUID, AT_GID, AT_SECURE, AT_UID};
use engine_cpu::ThreadCtx;
use engine_cpu::a64;
use engine_cpu::elf::{self, brk_base_after, build_stack, load_elf};
use engine_cpu::mem::FileId;
use engine_cpu::section::Object;
use engine_vfs::Overlay;
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl Process {
    fn program(&self, node: &engine_vfs::Node, path: &[u8]) -> R<Program> {
        let ov = &self.vfs.ov;
        let path = String::from_utf8_lossy(path).into_owned();
        let id = FileId {
            dev: Overlay::device(node),
            ino: node.st_ino(),
            offset: 0,
        };
        if node.inode.size >= memory::SHOWN
            && let Some(f) = memory::image_file(self, node)
        {
            return Ok(Program {
                bytes: Box::new(f.bytes),
                blob: Some(f.blob),
                image: f.large,
                path,
                id,
            });
        }
        Ok(Program {
            bytes: Box::new(ov.read_data(node)?),
            blob: None,
            image: None,
            path,
            id,
        })
    }

    /// An executable's bytes, canonical path and inode (for set-id bits). `flags`: as
    /// execveat's.
    fn read_whole(
        &self,
        dirfd: i32,
        path: &[u8],
        flags: u32,
    ) -> R<(Program, Vec<u8>, engine_vfs::inode::Inode)> {
        use engine_abi::flags::{AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW};
        let of_node = |n| match n {
            Ok((comps, node)) => Ok(Target::Ov { comps, node }),
            Err(EPERM) => Err(EACCES), // not a regular file
            Err(e) => Err(e),
        };
        let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
        let target = match path {
            b"" if flags & AT_EMPTY_PATH != 0 && dirfd != AT_FDCWD => {
                of_node(self.fd_node(dirfd as u64))?
            }
            _ => match self.lookup(dirfd, path, follow)? {
                Target::Virt {
                    node: vfs::VNode::FdLink(fd, _),
                    ..
                } if follow => of_node(self.file_node(&*self.link_file(fd)?))?,
                t => t,
            },
        };
        match target {
            Target::Ov { comps, node } => {
                if node.inode.is_symlink() {
                    return Err(ELOOP);
                }
                if !node.inode.is_reg() {
                    return Err(EACCES);
                }
                self.may(&node.inode, crate::perm::MAY_EXEC)?;
                let path = join(&comps);
                let data = self.program(&node, &path)?;
                use crate::inotify::*;
                for mask in [IN_OPEN, IN_ACCESS, IN_CLOSE_NOWRITE] {
                    event_at(mask, &comps, node.st_ino(), false);
                }
                Ok((data, path, node.inode.clone()))
            }
            Target::OvMissing { .. } => Err(ENOENT),
            Target::Virt { .. } => Err(EACCES),
        }
    }

    pub fn exec(&self, path: &[u8], argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>>) -> R<Box<ThreadCtx>> {
        if self.strace {
            // the first program: no call of a guest's starts it
            let path = String::from_utf8_lossy(path);
            // its first thread has the process's number, and is not this one yet
            strace::line_of(self, self.pid, &format!("execve({path:?}) = 0 (exec)"));
        }
        self.execveat(engine_abi::flags::AT_FDCWD, path, argv, envp, 0)
    }

    /// execve: replaces the process image. Errors before the point of no return
    /// leave the old image intact.
    pub fn execveat(
        &self,
        dirfd: i32,
        path: &[u8],
        mut argv: Vec<Vec<u8>>,
        envp: Vec<Vec<u8>>,
        flags: u32,
    ) -> R<Box<ThreadCtx>> {
        use engine_abi::flags::AT_FDCWD;
        if argv.is_empty() {
            argv.push(Vec::new()); // no program is started without argv[0] (Linux 5.18)
        }
        // what the program (and the interpreter of a script) gets as its name
        let named = match path {
            _ if dirfd == AT_FDCWD || path.starts_with(b"/") => path.to_vec(),
            b"" => format!("/dev/fd/{dirfd}").into_bytes(),
            _ => [format!("/dev/fd/{dirfd}/").as_bytes(), path].concat(),
        };
        let mut from = (dirfd, path.to_vec(), flags);
        let mut path = named;
        let mut data;
        let mut canon;
        let mut ino;
        let mut depth = 0;
        loop {
            (data, canon, ino) = self.read_whole(from.0, &from.1, from.2)?;
            if !data.starts_with(b"#!") {
                break;
            }
            // the interpreter could not open a descriptor that exec closes
            let closing = |t: &FdTable| {
                let e = t.fds.get(from.0 as usize);
                e.is_some_and(|e| e.as_ref().is_some_and(|e| e.cloexec))
            };
            if path != from.1 && closing(&self.fds.lock().unwrap()) {
                return Err(ENOENT);
            }
            depth += 1;
            if depth > 5 {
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
            from = (AT_FDCWD, path.clone(), 0);
        }
        if !data.starts_with(b"\x7fELF") {
            return Err(ENOEXEC);
        }
        // The first program says what this process is; later ones must be the same.
        let arm = elf::is_arm64(&data);
        let interp_data = match elf::check(&data)? {
            _ if arm != a64::active() && !self.exe.lock().unwrap().is_empty() => {
                return Err(ENOEXEC);
            }
            Some(ip) => {
                let d = self.read_whole(AT_FDCWD, &ip, 0)?.0;
                elf::check(&d).map_err(|_| ELIBBAD)?;
                if elf::is_arm64(&d) != arm {
                    return Err(ELIBBAD);
                }
                Some(d)
            }
            None => None,
        };
        // Point of no return: end the other threads (Linux de_thread), then tear
        // down the old image they could still be running in.
        self.zap_other_threads();
        self.cred.exec();
        *self.loan.lock().unwrap() = None; // the parent goes on
        for (s, v) in self.mem.vmas() {
            self.cpu().on_code_invalidate(s, v.end - s);
        }
        self.mem.clear();
        if arm {
            a64::activate();
        }
        sysvshm::sync(self);
        timing("exec: files read");
        let main = load_elf(&self.mem, self.cpu(), &data.source(), true)?;
        timing("exec: main ELF loaded + rewritten");
        let interp = match &interp_data {
            Some(d) => Some(load_elf(&self.mem, self.cpu(), &d.source(), false)?),
            None => None,
        };
        if interp.is_none() && !arm {
            self.mem.patch_late(); // the program is its own loader, if it loads anything
        }
        self.mem.set_brk_base(brk_base_after(&self.mem, main.hi));
        timing("exec: interpreter loaded + rewritten");
        let rsp = build_stack(&self.mem, &argv, &envp, &path, &main, interp.as_ref())?;
        {
            let mut t = self.fds.lock().unwrap();
            for fd in 0..t.fds.len() {
                if t.fds[fd].as_ref().is_some_and(|e| e.cloexec) {
                    let _ = t.close(fd as i32);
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
        {
            // Set-user/group-ID executables (su, sudo, passwd, ping): effective and
            // saved ids become the file's owner/group, unless no_new_privs. `ino` is
            // the ELF actually loaded: a #! script's own bits never count.
            let mut c = self.cred.lock().unwrap();
            if !c.caps.nnp {
                if ino.mode & crate::perm::S_ISUID != 0 {
                    (c.uid[1], c.uid[2]) = (ino.uid, ino.uid);
                }
                if ino.mode & (crate::perm::S_ISGID | 0o010) == crate::perm::S_ISGID | 0o010 {
                    (c.gid[1], c.gid[2]) = (ino.gid, ino.gid);
                }
            }
            c.exec();
            // what the C library asks to know if it runs set-user-ID (and then does not
            // trust LD_PRELOAD and the like)
            let at = rsp + 8 * (argv.len() + envp.len() + 3) as u64;
            self.attrs.auxv.store(at, Ordering::SeqCst);
            let secure = c.uid[1] != c.uid[0] || c.gid[1] != c.gid[0];
            let ids = [
                (AT_UID, c.uid[0]),
                (AT_EUID, c.uid[1]),
                (AT_GID, c.gid[0]),
                (AT_EGID, c.gid[1]),
                (AT_SECURE, secure as u32),
            ];
            for i in 0..32 {
                let k: u64 = guest::read_val(&self.mem, at + i * 16)?;
                if let Some((_, v)) = ids.iter().find(|(id, _)| *id == k) {
                    guest::write_val(&self.mem, at + i * 16 + 8, &(*v as u64))?;
                }
                if k == 0 {
                    break;
                }
            }
        }
        // the old image's signal stack is unmapped now
        signal::ALTSTACK.set(signal::NO_ALTSTACK);
        self.timers.clear_posix();
        self.aio.clear();
        self.attrs.dumpable.store(true, Ordering::SeqCst);
        *self.exe.lock().unwrap() = canon;
        *self.cmdline.lock().unwrap() = argv
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        *self.environ.lock().unwrap() = envp
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        signal::thread_sig().comm.lock().unwrap().clear();
        *self.comm.lock().unwrap() = path
            .rsplit(|&c| c == b'/')
            .next()
            .unwrap_or(&[])
            .iter()
            .take(15)
            .copied()
            .collect();
        crate::proctab::update(self);
        crate::proctab::set_state(crate::proctab::EXECED, true);
        let mut ctx = ThreadCtx::new();
        ctx.regs.rsp = rsp;
        ctx.regs.rip = interp.as_ref().unwrap_or(&main).entry;
        engine_vfs::faults::set_native(!arm);
        if arm {
            let vdso = signal::a64::trampoline(self)?;
            ctx.a64 = Some(a64::State::new(a64::Regs::at(ctx.regs.rip, rsp, vdso)));
        }
        Ok(ctx)
    }

    /// execve's de_thread: every other thread sees a pending wakeup (blocking syscalls
    /// return EINTR), is kicked out of guest code, and ends at its next loop turn
    /// without running guest code or touching guest memory.
    fn zap_other_threads(&self) {
        crate::task::end_all(self);
        let ep = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        EPOCH.set(ep);
        let me = TID.get();
        for _ in 0..2000 {
            if self.threads.load(Ordering::SeqCst) <= 1 {
                return;
            }
            for (t, e) in self.gthreads.lock().unwrap().iter() {
                if *t != me {
                    e.sig.wake.set();
                    // SAFETY: entries are removed (under this lock) before their thread
                    // exits or frees its ctx, so handle and ctx are live.
                    unsafe { engine_cpu::cpu::interrupt(e.handle as _, e.ctx as *mut ThreadCtx) };
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // shortcut: a thread stuck in a host call that no event ends outlives exec (it still
        // never re-enters guest code).
        eprintln!("winlinux: execve: other threads did not stop within 2 s");
    }

    /// True on a thread whose image was replaced by another thread's execve.
    pub fn zapped(&self) -> bool {
        self.epoch.load(Ordering::SeqCst) != EPOCH.get()
    }
}

/// A program file.
struct Program {
    bytes: Box<dyn std::ops::Deref<Target = [u8]>>,
    /// As in `memory::ImageFile`.
    blob: Option<[u8; 32]>,
    image: Option<Arc<Object>>,
    path: String,
    id: FileId,
}

impl Program {
    fn source(&self) -> elf::Source<'_> {
        elf::Source {
            data: self,
            name: &self.path,
            id: self.id,
            blob: self.blob.as_ref(),
            image: self.image.as_ref(),
        }
    }
}

impl std::ops::Deref for Program {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
