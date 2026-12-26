//! ioctl: terminals, sockets, pipes and what every file has.
use crate::guest::{read_val, write, write_val};
use crate::sys::ok;
use crate::tty::console_size;
use crate::vfs::{Dev, FileKind};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_abi::{Termios, Winsize};
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl Process {
    fn ioctl(&self, fd: u64, req: u32, arg: u64) -> R<Flow> {
        let f = self.fd(fd)?;
        if f.is_path() {
            return Err(EBADF);
        }
        // struct termios2 is struct termios (36 bytes) and then the two line speeds
        // (TCGETS2, which glibc 2.42's tcgetattr uses; TCSETS2, TCSETSW2, TCSETSF2)
        if req == 0x802c_542a {
            let r = self.ioctl(fd, TCGETS, arg)?;
            let cflag: u32 = read_val(&self.mem, arg + 8)?;
            let out = crate::tty::baud(cflag);
            let inp = crate::tty::baud(cflag >> 16);
            write_val(
                &self.mem,
                arg + 36,
                &[if inp != 0 { inp } else { out }, out],
            )?;
            return Ok(r);
        }
        if (0x402c_542b..=0x402c_542d).contains(&req) {
            read_val::<[u32; 2]>(&self.mem, arg + 36)?;
            return self.ioctl(fd, TCSETS + (req - 0x402c_542b), arg);
        }
        if let FileKind::Pty(t) = &f.kind
            && let Some(r) = crate::pty::ioctl(self, t, req, arg)
        {
            return r.map(Flow::Ret);
        }
        let tty = f.is_tty();
        // FIOSETOWN, SIOCSPGRP, FIOGETOWN, SIOCGPGRP
        if (0x8901..=0x8904).contains(&req)
            && matches!(f.kind, FileKind::Socket(_) | FileKind::Unix(_))
        {
            if req <= 0x8902 {
                let id: i32 = read_val(&self.mem, arg)?;
                return self.fcntl(fd, 8, id as i64 as u64);
            }
            if let Flow::Ret(id) = self.fcntl(fd, 9, 0)? {
                write_val(&self.mem, arg, &(id as i32))?;
            }
            return ok(0);
        }
        if (0x8910..=0x8950).contains(&req)
            && matches!(
                f.kind,
                FileKind::Socket(_)
                    | FileKind::Netlink(_)
                    | FileKind::Unix(_)
                    | FileKind::Packet(_)
            )
        {
            return crate::netlink::ifreq_ioctl(self, req, arg).map(Flow::Ret);
        }
        if let FileKind::Mem { path, .. } = &f.kind
            && req == 0xc060_6610
            && path.ends_with(b"/pagemap")
        {
            return crate::procself::pagemap_scan(self, path, arg).map(Flow::Ret);
        }
        if matches!(f.kind, FileKind::Dev(Dev::Random)) {
            return match req {
                0x8004_5200 => {
                    write_val(&self.mem, arg, &256u32)?; // RNDGETENTCNT, as in /proc/sys
                    ok(0)
                }
                // RNDADDTOENTCNT, RNDADDENTROPY, RNDZAPENTCNT, RNDCLEARPOOL, RNDRESEEDCRNG
                0x4004_5201 | 0x4008_5203 | 0x5204 | 0x5206 | 0x5207 => Err(EPERM),
                _ => Err(ENOTTY),
            };
        }
        match req {
            TCGETS if tty => {
                write_val(&self.mem, arg, &crate::tty::get())?;
                ok(0)
            }
            crate::tty::TCGETA if tty => {
                write(&self.mem, arg, &crate::tty::short(&crate::tty::get()))?;
                ok(0)
            }
            r if tty && crate::tty::long_form(r).is_some() => {
                let new = read_val(&self.mem, arg)?;
                crate::tty::set(&crate::tty::with_short(crate::tty::get(), new));
                ok(0)
            }
            TCSETS | TCSETSW | TCSETSF if tty => {
                crate::tty::set(&read_val::<Termios>(&self.mem, arg)?);
                ok(0)
            }
            TIOCGWINSZ if tty => {
                let (rows, cols) = console_size();
                write_val(
                    &self.mem,
                    arg,
                    &Winsize {
                        ws_row: rows,
                        ws_col: cols,
                        ..Default::default()
                    },
                )?;
                ok(0)
            }
            TIOCSWINSZ if tty => ok(0),
            TIOCGPGRP if tty => {
                let fg = match crate::tty::fg_pgrp() {
                    0 => crate::proctab::my_ids(self).0,
                    g => g,
                };
                write_val(&self.mem, arg, &(fg as i32))?;
                ok(0)
            }
            TIOCSPGRP if tty => {
                let g: i32 = read_val(&self.mem, arg)?;
                if g <= 0 {
                    return Err(EINVAL);
                }
                crate::tty::set_fg_pgrp(g as u32);
                ok(0)
            }
            FIONREAD => {
                let left = match &f.kind {
                    FileKind::Inotify(i) => i.pending() as u64,
                    FileKind::Pipe(_) | FileKind::Socket(_) | FileKind::Unix(_) => f.size(),
                    _ => f.size().saturating_sub(*f.pos.lock().unwrap()),
                };
                write_val(&self.mem, arg, &(left.min(i32::MAX as u64) as i32))?;
                ok(0)
            }
            // SIOCGSTAMP, SIOCGSTAMPNS
            0x8906 | 0x8907 if matches!(&f.kind, FileKind::Socket(s) if s.ty == 2) => {
                let FileKind::Socket(s) = &f.kind else {
                    return Err(ENOTTY);
                };
                let ns = s.dgram.stamp()?;
                let frac = ns % 1_000_000_000 / if req == 0x8906 { 1000 } else { 1 };
                write_val(&self.mem, arg, &[ns / 1_000_000_000, frac])?;
                ok(0)
            }
            // SIOCATMARK. shortcut: never at the mark, Winsock says something else
            0x8905 if matches!(&f.kind, FileKind::Socket(s) if s.ty == 1) => {
                write_val(&self.mem, arg, &0i32)?;
                ok(0)
            }
            // TIOCOUTQ (SIOCOUTQ)
            0x5411 if matches!(f.kind, FileKind::Unix(_)) => {
                let FileKind::Unix(u) = &f.kind else {
                    return Err(ENOTTY);
                };
                write_val(&self.mem, arg, &(u.unsent().min(i32::MAX as u64) as i32))?;
                ok(0)
            }
            FIONBIO => {
                let on: i32 = read_val(&self.mem, arg)?;
                if on != 0 {
                    f.flags.fetch_or(O_NONBLOCK, Ordering::Relaxed);
                } else {
                    f.flags.fetch_and(!O_NONBLOCK, Ordering::Relaxed);
                }
                ok(0)
            }
            // FIOASYNC (O_ASYNC)
            0x5452 => {
                let on: i32 = read_val(&self.mem, arg)?;
                let f = self.fd(fd)?;
                if on != 0 {
                    f.flags.fetch_or(crate::sigsend::O_ASYNC, Ordering::SeqCst);
                } else {
                    f.flags
                        .fetch_and(!crate::sigsend::O_ASYNC, Ordering::SeqCst);
                }
                ok(0)
            }
            FIOCLEX | 0x5450 => {
                let mut t = self.fds.lock().unwrap();
                if let Some(Some(e)) = t.fds.get_mut(fd as u32 as usize) {
                    e.cloexec = req == FIOCLEX;
                }
                ok(0)
            }
            _ => Err(ENOTTY),
        }
    }
}

pub(crate) fn sys_ioctl(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let r = p.ioctl(a[0], a[1] as u32, a[2])?;
    if a[1] as u32 == 0x5452 {
        crate::sigsend::watch_async(p, &p.fd(a[0])?, a[0] as u32);
    }
    Ok(r)
}
