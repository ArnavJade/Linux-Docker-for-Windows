//! The host console as the container's terminal (`winlinux run` from a console
//! = `docker run -it`). The guest's termios lives in a small named section shared
//! by every process of the container (one tty state, like the kernel's); TCSETS
//! also applies the matching console modes:
//! ICANON -> ENABLE_LINE_INPUT, ECHO -> ENABLE_ECHO_INPUT, ISIG ->
//! ENABLE_PROCESSED_INPUT, !ICANON -> ENABLE_VIRTUAL_TERMINAL_INPUT (keys arrive
//! as VT sequences), !(OPOST|ONLCR) -> DISABLE_NEWLINE_AUTO_RETURN.
//! Ctrl-C / Ctrl-Break become SIGINT / SIGQUIT, console resizes SIGWINCH.
// HANDLEs are opaque kernel values typed as pointers; they are never dereferenced.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use crate::Process;
use crate::signal::SigInfo;
use engine_abi::Termios;
use engine_vfs::named::CreateFileMappingW;
use std::sync::{Mutex, OnceLock, Weak};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::Memory::*;

const ISIG: u32 = 0o1;
const ICANON: u32 = 0o2;
const ECHO: u32 = 0o10;
const ICRNL: u32 = 0o400;
const OPOST: u32 = 0o1;
const ONLCR: u32 = 0o4;

/// Set for this process and its forked children once relay.rs owns the console.
pub const RELAY_ENV: &str = "WINLINUX_RELAY";

/// The shared termios (address of the mapped section), set by `attach`.
static TERM: OnceLock<usize> = OnceLock::new();
static PROC: Mutex<Option<Weak<Process>>> = Mutex::new(None);

pub(crate) fn default_termios() -> Termios {
    let mut t = Termios {
        c_iflag: ICRNL | 0o2000, // ICRNL IXON
        c_oflag: OPOST | ONLCR,
        c_cflag: 0o17 | 0o60 | 0o200, // B38400 CS8 CREAD
        c_lflag: ISIG | ICANON | ECHO | 0o20 | 0o40 | 0o1000 | 0o4000 | 0o100000, // ECHOE ECHOK ECHOCTL ECHOKE IEXTEN
        ..Default::default()
    };
    t.c_cc[..17].copy_from_slice(&[3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0]);
    t
}

fn std_in() -> HANDLE {
    // SAFETY: trivially safe query.
    unsafe { GetStdHandle(STD_INPUT_HANDLE) }
}
fn std_out() -> HANDLE {
    // SAFETY: trivially safe query.
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
}

pub fn is_console(h: HANDLE) -> bool {
    let mut m = 0;
    // SAFETY: plain query into a local.
    unsafe { GetConsoleMode(h, &mut m) != 0 }
}

/// Is stdin or stdout a real console (tty.rs then is the container's terminal)?
/// Never when relay.rs serves the terminal (this process or the exec it descends from).
pub fn on_console() -> bool {
    std::env::var_os(RELAY_ENV).is_none() && (is_console(std_in()) || is_console(std_out()))
}

/// Called when a process starts running: maps the container's tty state and
/// hooks Ctrl-C and resizes. No-op when neither stdin nor stdout is a console.
pub fn attach(p: &std::sync::Arc<Process>) {
    if !on_console() {
        return;
    }
    *PROC.lock().unwrap() = Some(std::sync::Arc::downgrade(p));
    TERM.get_or_init(|| {
        let name: Vec<u16> = format!(
            "Local\\winlinux-tty-{}",
            String::from_utf8_lossy(&p.hostname)
        )
        .encode_utf16()
        .chain([0])
        .collect();
        // SAFETY: pagefile-backed named section of one page, mapped for the
        // process lifetime (never unmapped); zero-filled when new.
        unsafe {
            let h = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                0,
                4096,
                name.as_ptr(),
            );
            let created = GetLastError() != ERROR_ALREADY_EXISTS;
            let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
            let t = v.Value as *mut Termios;
            if created {
                t.write(default_termios());
                SetConsoleCP(65001);
                SetConsoleOutputCP(65001);
                apply(&*t);
            }
            SetConsoleCtrlHandler(Some(on_ctrl), 1);
            t as usize
        }
    });
    std::thread::spawn(|| {
        let mut last = crate::sys::console_size();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(250));
            let now = crate::sys::console_size();
            if now != last {
                last = now;
                if !raise(28) {
                    return; // SIGWINCH; the process is gone
                }
            }
        }
    });
}

/// Raises `sig` in the attached process; false if there is none any more.
/// `fg_only`: only if it is in the tty's foreground process group (Ctrl-C).
fn raise_if(sig: u32, fg_only: bool) -> bool {
    match PROC.lock().unwrap().as_ref().and_then(|w| w.upgrade()) {
        Some(p) => {
            let fg = fg_pgrp();
            if !fg_only || fg == 0 || crate::proctab::my_ids(&p).0 == fg {
                p.raise(SigInfo::user(sig, 0));
            }
            true
        }
        None => false,
    }
}

fn raise(sig: u32) -> bool {
    raise_if(sig, false)
}

unsafe extern "system" fn on_ctrl(ty: u32) -> i32 {
    match ty {
        CTRL_C_EVENT => raise_if(2, true) as i32,
        CTRL_BREAK_EVENT => raise_if(3, true) as i32,
        _ => 0,
    }
}

/// The tty's foreground process group (TIOCGPGRP); lives in the shared tty page
/// after the termios. 0 = never set (every process on the console is foreground).
fn fg_cell() -> Option<&'static std::sync::atomic::AtomicU32> {
    // SAFETY: the page stays mapped for the process lifetime; offset 2048 is past
    // the termios and 4-byte aligned.
    TERM.get()
        .map(|&t| unsafe { &*((t + 2048) as *const std::sync::atomic::AtomicU32) })
}

pub fn fg_pgrp() -> u32 {
    fg_cell().map_or(0, |c| c.load(std::sync::atomic::Ordering::SeqCst))
}

/// Line speed of the CBAUD bits of `cflag`. shortcut: BOTHER (a custom speed) reads as
/// 38400; neither a console nor a pty has a line speed.
pub fn baud(cflag: u32) -> u32 {
    const LOW: [u32; 16] = [
        0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400,
    ];
    const HIGH: [u32; 16] = [
        38400, 57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000,
        2000000, 2500000, 3000000, 3500000, 4000000,
    ];
    let table = if cflag & 0o10000 != 0 { HIGH } else { LOW };
    table[cflag as usize & 0o17]
}

/// TIOCSPGRP
pub fn set_fg_pgrp(pgrp: u32) {
    if let Some(c) = fg_cell() {
        c.store(pgrp, std::sync::atomic::Ordering::SeqCst);
    }
}

/// TCGETS
pub fn get() -> Termios {
    match TERM.get() {
        // SAFETY: the section stays mapped for the process lifetime.
        Some(&t) => unsafe { (t as *const Termios).read_volatile() },
        None => default_termios(),
    }
}

/// struct termio, the short form of struct termios: four u16 flags, c_line, c_cc[8].
pub(crate) const TCGETA: u32 = 0x5405;

/// The TCSETS* that TCSETA, TCSETAW and TCSETAF are the short forms of.
pub(crate) fn long_form(req: u32) -> Option<u32> {
    (0x5406..=0x5408).contains(&req).then(|| req - 4)
}

pub(crate) fn short(t: &Termios) -> [u8; 17] {
    let mut b = [0; 17];
    let flags = [t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag];
    for (d, f) in b.chunks_mut(2).zip(flags) {
        d.copy_from_slice(&(f as u16).to_le_bytes());
    }
    b[8] = t.c_line;
    b[9..].copy_from_slice(&t.c_cc[..8]);
    b
}

/// `t` with what a struct termio says; the upper halves of the flags stay.
pub(crate) fn with_short(mut t: Termios, b: [u8; 17]) -> Termios {
    let flags = [
        &mut t.c_iflag,
        &mut t.c_oflag,
        &mut t.c_cflag,
        &mut t.c_lflag,
    ];
    for (f, s) in flags.into_iter().zip(b.chunks(2)) {
        *f = *f & !0xffff | u16::from_le_bytes([s[0], s[1]]) as u32;
    }
    t.c_line = b[8];
    t.c_cc[..8].copy_from_slice(&b[9..]);
    t
}

/// TCSETS*: store and apply to the console.
pub fn set(t: &Termios) {
    if let Some(&p) = TERM.get() {
        // SAFETY: as in `get`.
        unsafe { (p as *mut Termios).write_volatile(*t) };
    }
    apply(t);
}

fn apply(t: &Termios) {
    let (i, o) = (std_in(), std_out());
    let mut m = 0;
    // SAFETY: console mode queries/updates on our std handles (failures ignored:
    // the handle may be redirected).
    unsafe {
        if GetConsoleMode(i, &mut m) != 0 {
            m &= !(ENABLE_LINE_INPUT
                | ENABLE_ECHO_INPUT
                | ENABLE_PROCESSED_INPUT
                | ENABLE_VIRTUAL_TERMINAL_INPUT);
            let canon = t.c_lflag & ICANON != 0;
            if canon {
                m |= ENABLE_LINE_INPUT;
                if t.c_lflag & ECHO != 0 {
                    m |= ENABLE_ECHO_INPUT;
                }
            } else {
                m |= ENABLE_VIRTUAL_TERMINAL_INPUT;
            }
            if t.c_lflag & ISIG != 0 {
                m |= ENABLE_PROCESSED_INPUT;
            }
            SetConsoleMode(i, m);
        }
        let mut out = ENABLE_PROCESSED_OUTPUT
            | ENABLE_WRAP_AT_EOL_OUTPUT
            | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        if t.c_oflag & (OPOST | ONLCR) != OPOST | ONLCR {
            out |= DISABLE_NEWLINE_AUTO_RETURN;
        }
        SetConsoleMode(o, out);
        SetConsoleMode(GetStdHandle(STD_ERROR_HANDLE), out);
    }
}

/// Post-processes `n` bytes just read from the console: CRLF -> LF in canonical
/// mode (a line that is only ^D = EOF), CR -> LF with ICRNL. Returns the new length.
pub fn fix_input(buf: &mut [u8], n: usize) -> usize {
    let t = get();
    if t.c_lflag & ICANON != 0 {
        if buf[..n] == [4, b'\r', b'\n'] {
            return 0;
        }
        let mut w = 0;
        for r in 0..n {
            if buf[r] == b'\r' && r + 1 < n && buf[r + 1] == b'\n' {
                continue;
            }
            buf[w] = buf[r];
            w += 1;
        }
        return w;
    }
    if t.c_iflag & ICRNL != 0 {
        for b in &mut buf[..n] {
            if *b == b'\r' {
                *b = b'\n';
            }
        }
    }
    n
}

/// A console read that returned nothing: Ctrl-C (EINTR, once the handler thread
/// has raised SIGINT) or Ctrl-Z (EOF).
pub fn empty_read_interrupted() -> bool {
    std::thread::sleep(std::time::Duration::from_millis(20));
    PROC.lock()
        .unwrap()
        .as_ref()
        .and_then(|w| w.upgrade())
        .is_some_and(|p| p.signal_pending())
}

/// Restores the console modes and code pages it had when created.
struct ConsoleGuard {
    modes: [(HANDLE, u32); 3],
    cp: (u32, u32),
}

static SAVED: Mutex<Option<ConsoleGuard>> = Mutex::new(None);

/// Remembers the console state to restore at exit (the CLI, before running).
pub fn save_console() {
    *SAVED.lock().unwrap() = Some(console_guard());
}

/// Switches a real console to raw VT mode for relay.rs; false without a console.
pub fn raw_console() -> bool {
    if !is_console(std_in()) || !is_console(std_out()) {
        return false;
    }
    // SAFETY: console settings of this process.
    unsafe {
        SetConsoleCP(65001);
        SetConsoleOutputCP(65001);
    }
    apply(&Termios::default());
    true
}

/// Restores what `save_console` remembered (no-op in other processes).
pub fn restore_console() {
    SAVED.lock().unwrap().take();
}

fn console_guard() -> ConsoleGuard {
    let mut modes = [(std_in(), 0), (std_out(), 0), (std::ptr::null_mut(), 0)];
    // SAFETY: trivially safe query.
    modes[2].0 = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    for (h, m) in &mut modes {
        // SAFETY: plain query into a local.
        unsafe { GetConsoleMode(*h, m) };
    }
    // SAFETY: trivially safe queries.
    let cp = unsafe { (GetConsoleCP(), GetConsoleOutputCP()) };
    ConsoleGuard { modes, cp }
}

// SAFETY: console HANDLEs are process-wide kernel handles usable from any thread.
unsafe impl Send for ConsoleGuard {}

impl Drop for ConsoleGuard {
    fn drop(&mut self) {
        // SAFETY: restoring values read from the same handles (no-ops if not consoles).
        unsafe {
            for (h, m) in self.modes {
                if m != 0 {
                    SetConsoleMode(h, m);
                }
            }
            SetConsoleCP(self.cp.0);
            SetConsoleOutputCP(self.cp.1);
        }
    }
}

pub(crate) fn console_size() -> (u16, u16) {
    use windows_sys::Win32::System::Console::*;
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: plain Win32 query into a local struct.
    let okk = unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) };
    if okk == 0 {
        return (24, 80);
    }
    let w = &info.srWindow;
    ((w.Bottom - w.Top + 1) as u16, (w.Right - w.Left + 1) as u16)
}
