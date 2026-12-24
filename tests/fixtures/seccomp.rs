// seccomp fixture (D99): filter needs no_new_privs, ERRNO/TRAP (SIGSYS siginfo)/
// KILL_PROCESS actions, filters inherited by fork, PR_GET_SECCOMP, strict mode.
// Run with `winlinux run --security-opt seccomp=unconfined --host-elf target/fixtures/seccomp
// alpine:3.20` (under a profile strict mode is EINVAL, as in Linux).
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

unsafe extern "C" {
    fn syscall(nr: i64, ...) -> i64;
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
    fn __errno_location() -> *mut i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
}

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: i32,
    restorer: usize,
}

#[repr(C)]
struct Filter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct Prog {
    len: u16,
    filter: *const Filter,
}

const ARCH: u32 = 0xC000_003E;
static SYS_NR: AtomicI32 = AtomicI32::new(-1);
static SYS_ARCH: AtomicU32 = AtomicU32::new(0);
static SYS_ERRNO: AtomicI32 = AtomicI32::new(-1);
static SYS_CODE: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_sigsys(_sig: i32, info: *const u8, _uc: *const u8) {
    // SAFETY: the kernel hands a valid siginfo_t (128 bytes).
    unsafe {
        let rd = |o: usize| i32::from_ne_bytes(*(info.add(o) as *const [u8; 4]));
        SYS_ERRNO.store(rd(4), Ordering::SeqCst);
        SYS_CODE.store(rd(8), Ordering::SeqCst);
        SYS_NR.store(rd(24), Ordering::SeqCst);
        SYS_ARCH.store(rd(28) as u32, Ordering::SeqCst);
    }
}

fn f(code: u16, jt: u8, jf: u8, k: u32) -> Filter {
    Filter { code, jt, jf, k }
}

fn errno() -> i32 {
    // SAFETY: libc's thread-local errno.
    unsafe { *__errno_location() }
}

fn install(fl: &[Filter]) -> i64 {
    let p = Prog {
        len: fl.len() as u16,
        filter: fl.as_ptr(),
    };
    // SAFETY: seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog)
    unsafe { syscall(317, 1i64, 0i64, &p as *const Prog) }
}

/// (NoNewPrivs, Seccomp) as /proc/PID/status says.
fn proc_status(pid: &str) -> (String, String) {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let get = |k: &str| {
        let v = s.lines().find_map(|l| l.strip_prefix(k));
        v.unwrap().trim().to_string()
    };
    (get("NoNewPrivs:"), get("Seccomp:"))
}

fn main() {
    // SAFETY: raw syscalls and libc calls on locals; children only _exit().
    unsafe {
        assert_eq!(syscall(157, 21i64), 0, "PR_GET_SECCOMP before");
        let mut st = 0;        // strict mode: read/write/_exit only, anything else is SIGKILL
        let pid = fork();
        if pid == 0 {
            if syscall(157, 22i64, 1i64) != 0 {
                _exit(5);
            }
            syscall(1, 1i64, b"".as_ptr(), 0i64);
            syscall(39); // getpid -> SIGKILL
            syscall(60, 6i64);
        }
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st & 0x7f, 9, "strict mode kills with SIGKILL (status {st:#x})");
        // getppid -> ERRNO(42), uname -> TRAP(7), else ALLOW
        let prog = [
            f(0x20, 0, 0, 4),
            f(0x15, 1, 0, ARCH),
            f(0x06, 0, 0, 0x8000_0000),
            f(0x20, 0, 0, 0),
            f(0x15, 0, 1, 110),
            f(0x06, 0, 0, 0x0005_0000 | 42),
            f(0x15, 0, 1, 63),
            f(0x06, 0, 0, 0x0003_0000 | 7),
            f(0x06, 0, 0, 0x7fff_0000),
        ];
        assert_eq!(install(&prog), -1);
        assert_eq!(errno(), 13, "EACCES without no_new_privs (no CAP_SYS_ADMIN)");
        assert_eq!(syscall(157, 38i64, 1i64, 0i64, 0i64, 0i64), 0); // PR_SET_NO_NEW_PRIVS
        // USER_NOTIF: Linux has it, winlinux says EOPNOTSUPP
        let r = syscall(317, 2i64, 0i64, &0x7fc0_0000u32 as *const u32);
        assert!(r == 0 || errno() == 95, "USER_NOTIF: {r} errno {}", errno());
        assert_eq!(syscall(317, 2i64, 0i64, &0x0005_0000u32 as *const u32), 0);
        assert_eq!(install(&prog), 0);
        assert_eq!(syscall(157, 21i64), 2, "PR_GET_SECCOMP filter");

        assert_eq!(syscall(110), -1);
        assert_eq!(errno(), 42, "ERRNO action");
        let sa = SigAction {
            handler: on_sigsys as *const () as usize,
            mask: [0; 16],
            flags: 4, // SA_SIGINFO (libc adds SA_RESTORER)
            restorer: 0,
        };
        assert_eq!(sigaction(31, &sa, std::ptr::null_mut()), 0);
        let mut uts = [0u8; 390];
        assert_eq!(syscall(63, uts.as_mut_ptr()), 63, "TRAP skips the call, rax = its number");
        assert_eq!(uts, [0; 390]);
        assert_eq!(SYS_NR.load(Ordering::SeqCst), 63, "si_syscall");
        assert_eq!(SYS_ARCH.load(Ordering::SeqCst), ARCH, "si_arch");
        assert_eq!(SYS_ERRNO.load(Ordering::SeqCst), 7, "si_errno = RET_DATA");
        assert_eq!(SYS_CODE.load(Ordering::SeqCst), 1, "SYS_SECCOMP");

        // as /proc says, of this process and to another one
        let on = ("1".to_string(), "2".to_string());
        assert_eq!(proc_status("self"), on);
        let me = std::process::id().to_string();
        let pid = fork();
        if pid == 0 {
            _exit((proc_status(&me) != on) as i32);
        }
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "/proc/{me}/status of another process");

        // inherited by fork; a stacked KILL_PROCESS filter wins over ALLOW
        let pid = fork();
        if pid == 0 {
            let ok = syscall(110) == -1 && errno() == 42;
            let kill_getpgrp = [
                f(0x20, 0, 0, 0),
                f(0x15, 0, 1, 111),
                f(0x06, 0, 0, 0x8000_0000),
                f(0x06, 0, 0, 0x7fff_0000),
            ];
            if !ok || install(&kill_getpgrp) != 0 {
                _exit(3);
            }
            syscall(111); // getpgrp -> SIGSYS
            _exit(4);
        }
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st & 0x7f, 31, "killed by SIGSYS (status {st:#x})");

    }
    println!("seccomp OK");
}
