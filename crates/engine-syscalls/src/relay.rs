//! `-t` without the console model of tty.rs: the container process gets a software
//! pty (pty.rs) as fd 0-2 and controlling terminal, and this host process relays
//! between the pty master and its own stdin/stdout, like the docker client and shim
//! do. Used for `run -t` with redirected stdio (winlinux-dockerd) and `exec -t`.
use crate::pty::Pty;
use crate::vfs::{FdEntry, FileKind, OpenFile, Stdio, std_handle};
use crate::{Process, R};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};

struct Relay {
    pty: Pty,
    /// Held while a chunk of output is between the pty and stdout (see `drain`).
    out: Mutex<()>,
}

static RELAY: OnceLock<Relay> = OnceLock::new();

/// Installs the pty as fds 0-2 of `p` (a new session's leader) and starts relaying.
/// Call before `p` runs, with its final pid.
pub fn start(p: &Process) -> R<()> {
    let pty = Pty::create(&p.hostname)?;
    pty.lead(p.pid);
    let slave = Pty::attach(&p.hostname, pty.n, false, false)?;
    let file = OpenFile::new(FileKind::Pty(slave), engine_abi::flags::O_RDWR);
    for fd in 0..3 {
        let file = file.clone();
        let e = FdEntry {
            file,
            cloexec: false,
        };
        p.fds.lock().unwrap().set(fd, e);
    }
    let console = crate::tty::raw_console();
    if console {
        // SAFETY: called before the guest runs; no other thread reads the environment.
        unsafe { std::env::set_var(crate::tty::RELAY_ENV, "1") };
        let (r, c) = crate::sys::console_size();
        pty.resize(r, c);
    }
    let Ok(()) = RELAY.set(Relay {
        pty,
        out: Mutex::new(()),
    }) else {
        return Err(engine_abi::errno::EBUSY);
    };
    let r = RELAY.get().unwrap();
    std::thread::spawn(move || input(r));
    std::thread::spawn(move || {
        while pump(r) {
            std::thread::sleep(Duration::from_millis(2));
        }
    });
    if console {
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(250));
                let (rows, cols) = crate::sys::console_size();
                r.pty.resize(rows, cols);
            }
        });
    }
    Ok(())
}

/// Host stdin -> pty. EOF only ends the relay: the terminal stays open, as in docker.
fn input(r: &Relay) {
    let mut buf = [0u8; 4096];
    loop {
        let mut n = 0u32;
        // SAFETY: reads our stdin into a local buffer of the given size.
        let ok = unsafe {
            ReadFile(
                std_handle(Stdio::In),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut n,
                std::ptr::null_mut(),
            )
        };
        let mut b = &buf[..n as usize];
        if ok == 0 || b.is_empty() {
            return;
        }
        while !b.is_empty() {
            match r.pty.write(b, false) {
                Ok(k) => b = &b[k..],
                Err(_) => return,
            }
        }
    }
}

/// Copies everything the pty holds to stdout; false once stdout is gone.
fn pump(r: &Relay) -> bool {
    let _g = r.out.lock().unwrap();
    let mut buf = [0u8; 16384];
    while let Ok(n) = r.pty.read(&mut buf, true) {
        let mut b = &buf[..n];
        while !b.is_empty() {
            let mut k = 0u32;
            // SAFETY: writes a local buffer to our stdout.
            let ok = unsafe {
                WriteFile(
                    std_handle(Stdio::Out),
                    b.as_ptr(),
                    b.len() as u32,
                    &mut k,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return false;
            }
            b = &b[k as usize..];
        }
    }
    true
}

/// Before the host process exits: everything the container printed reaches stdout.
pub fn drain() {
    if let Some(r) = RELAY.get() {
        pump(r);
    }
}
