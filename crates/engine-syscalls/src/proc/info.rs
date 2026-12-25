//! What /proc shows of this process.
use crate::vfs::{self, FileKind, OpenFile, ProcInfo, join};
use crate::{Process, memfd, proctab};
use std::sync::atomic::Ordering;

impl Process {
    pub fn proc_info(&self) -> ProcInfo {
        let mounts = self.vfs.ov.mounted();
        let fd_paths = {
            let t = self.fds.lock().unwrap();
            t.fds
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.as_ref().map(|e| (i as i32, self.file_path(&e.file))))
                .collect()
        };
        let vsize = self.mem.vmas().iter().map(|(s, v)| v.end - s).sum();
        let (pgid, sid) = crate::proctab::my_ids(self);
        let row = crate::proctab::get(self.pid).unwrap_or_default();
        let state = |s: bool| if s { proctab::SLEEPING } else { 0 };
        let tids: std::collections::BTreeMap<_, _> = (self.gthreads.lock().unwrap().iter())
            .map(|(&t, e)| {
                let t = vfs::Thread {
                    tid: t,
                    state: state(e.sig.asleep.load(Ordering::SeqCst)),
                    blocked: e.sig.mask.load(Ordering::SeqCst),
                    comm: e.sig.comm.lock().unwrap().clone(),
                };
                (t.tid, t)
            })
            .collect();
        // bit N-1 of each: signal N is ignored, has a handler
        let mut sigs = [0u64; 3];
        for (n, a) in self.sig.lock().unwrap().actions.iter().enumerate().skip(1) {
            match a.handler {
                0 => {}
                1 => sigs[1] |= 1 << (n - 1),
                _ => sigs[2] |= 1 << (n - 1),
            }
        }
        sigs[0] = tids.get(&self.pid).map_or(0, |t| t.blocked);
        let c = self.cred.leader();
        let me = crate::proctab::Info {
            pid: self.pid,
            winpid: std::process::id(),
            ppid: crate::proctab::ppid(self),
            pgid,
            sid,
            uid: c.uid[1],
            gid: c.gid[1],
            threads: self.threads.load(Ordering::SeqCst) as u32,
            start_ns: row.start_ns,
            comm: self.comm.lock().unwrap().clone(),
            cmdline: Vec::new(),
            job: 0, // a stopped process cannot read its own /proc
            state: tids.get(&self.pid).map_or(0, |t| t.state),
            cred: Some(c.clone()),
            sigs,
            ..row
        };
        ProcInfo {
            me,
            vsize,
            exe: self.exe.lock().unwrap().clone(),
            cmdline: self.cmdline.lock().unwrap().clone(),
            environ: self.environ.lock().unwrap().clone(),
            hostname: self.hostname.clone(),
            fd_paths,
            tids,
            mem: self.mem.clone(),
            cwd: join(&self.cwd.lock().unwrap()),
            mounts,
        }
    }

    /// PR_GET_NAME of thread `tid`.
    pub fn comm_of(&self, tid: u32) -> Vec<u8> {
        let own = match self.gthreads.lock().unwrap().get(&tid) {
            Some(t) if tid != self.pid => t.sig.comm.lock().unwrap().clone(),
            _ => Vec::new(),
        };
        if own.is_empty() {
            return self.comm.lock().unwrap().clone();
        }
        own
    }

    /// PR_SET_NAME of thread `tid`: the main thread's is the name of the process.
    /// shortcut: a thread cannot have an empty name.
    pub fn set_comm(&self, tid: u32, name: &[u8]) {
        if tid == self.pid {
            *self.comm.lock().unwrap() = name.to_vec();
            proctab::update(self);
        } else if let Some(t) = self.gthreads.lock().unwrap().get(&tid) {
            *t.sig.comm.lock().unwrap() = name.to_vec();
        }
    }

    /// Path of an open file as /proc/self/fd shows it.
    pub fn file_path(&self, f: &OpenFile) -> Vec<u8> {
        match &f.kind {
            FileKind::Host { node, .. } | FileKind::Empty { node, .. } => {
                let comps = &f.comps().unwrap_or_default();
                let mut p = match memfd::name_of(comps) {
                    Some(n) => [b"/memfd:", n].concat(),
                    None => join(comps),
                };
                // the path no longer names this inode (unlinked, or replaced): as Linux
                if !matches!(self.vfs.ov.walk(comps), Ok(n) if (n.layer, n.ino) == (node.layer, node.ino))
                {
                    p.extend_from_slice(b" (deleted)");
                }
                p
            }
            FileKind::Dir { .. } => join(&f.comps().unwrap_or_default()),
            FileKind::Mem { path, .. } => path.clone(),
            FileKind::Dev(d) => format!("/dev/{}", format!("{d:?}").to_lowercase()).into_bytes(),
            FileKind::Stdio(_) if f.is_tty() => b"/dev/pts/0".to_vec(),
            FileKind::Stdio(s) => format!("pipe:[{}]", *s as u32 + 1).into_bytes(),
            FileKind::Pipe(h) => match f.fifo.get() {
                Some((comps, _)) => join(comps),
                None => format!("pipe:[{}]", h.id().unwrap_or(0)).into_bytes(),
            },
            FileKind::Epoll(_) => b"anon_inode:[eventpoll]".to_vec(),
            FileKind::Unix(u) => format!("socket:[{}]", u.ino()).into_bytes(),
            FileKind::Socket(s) => format!("socket:[{}]", s.ino()).into_bytes(),
            FileKind::Netlink(n) => format!("socket:[{}]", n.ino).into_bytes(),
            FileKind::EventFd(_) => b"anon_inode:[eventfd]".to_vec(),
            FileKind::TimerFd(_) => b"anon_inode:[timerfd]".to_vec(),
            FileKind::SignalFd(_) => b"anon_inode:[signalfd]".to_vec(),
            FileKind::PidFd(_) => b"anon_inode:[pidfd]".to_vec(),
            FileKind::Inotify(_) => b"anon_inode:inotify".to_vec(),
            FileKind::Mq(m) => m.path(),
            FileKind::Pty(t) if t.master => b"/dev/ptmx".to_vec(),
            FileKind::Pty(t) if t.ctty => b"/dev/tty".to_vec(),
            FileKind::Pty(t) => format!("/dev/pts/{}", t.n).into_bytes(),
        }
    }
}
