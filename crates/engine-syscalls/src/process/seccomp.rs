//! seccomp (D99): strict mode and classic-BPF filters, run on every guest syscall
//! by the thread loop (`Process::run_thread`). State is per host process, which
//! hosts exactly one guest process: kept over execve, copied by fork (`save`/`load`).
//!
//! shortcut: filters apply to every thread of the process (as if each install used
//! SECCOMP_FILTER_FLAG_TSYNC), KILL_THREAD kills the whole process, and there is no
//! tracer or user-notify listener (RET_TRACE returns ENOSYS as with no tracer;
//! NEW_LISTENER is EINVAL). Upgrade when a workload installs per-thread filters.
//!
//! The container's own profile is Docker's default one (`profile`), or a custom one
//! (`seccomp_profile.rs`), which counts as one more filter.
use crate::guest::{read_val, write};
use crate::seccomp_profile::Profile;
use crate::sys::ok;
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_KILL_THREAD: u32 = 0;
const RET_TRAP: u32 = 0x0003_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_USER_NOTIF: u32 = 0x7fc0_0000;
const RET_TRACE: u32 = 0x7ff0_0000;
const RET_LOG: u32 = 0x7ffc_0000;
const RET_ALLOW: u32 = 0x7fff_0000;
const ACTION: u32 = 0xffff_0000;
const MAX_LEN: usize = 4096;
const MAX_TOTAL: usize = 32768;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// 0 = disabled, 1 = strict, 2 = filter (PR_GET_SECCOMP).
static MODE: AtomicU8 = AtomicU8::new(0);
static FILTERS: RwLock<Vec<Arc<Vec<Insn>>>> = RwLock::new(Vec::new());
/// The capability set of a container under Docker's default profile, or `UNCONFINED`.
static PROFILE: AtomicU64 = AtomicU64::new(UNCONFINED);
const UNCONFINED: u64 = u64::MAX;
/// `--security-opt seccomp=FILE`: its text (for fork) and table, and the container's caps.
static CUSTOM: OnceLock<(u64, String, Profile)> = OnceLock::new();

/// Puts the process, and its children, under Docker's default profile. `caps` is the set the
/// container was made with: Docker writes the profile for it, whatever a thread drops later.
pub fn confine(caps: u64) {
    PROFILE.store(caps, Ordering::Relaxed);
}

/// `confine` with a profile of the user's; an empty one leaves the process unconfined.
pub fn confine_custom(json: &str, caps: u64) -> Result<(), String> {
    let p =
        Profile::parse(json, caps).map_err(|e| format!("Decoding seccomp profile failed: {e}"))?;
    if let Some(p) = p {
        let _ = CUSTOM.set((caps, json.to_string(), p));
    }
    Ok(())
}

/// The error Docker's default profile (moby: seccomp/default.json) has for a call, only for
/// those that would be answered differently without it.
fn profile(x86: u64, args: &[u64; 6]) -> Option<i32> {
    use crate::perm::CAP_SYS_ADMIN;
    const CAP_SYS_PTRACE: u32 = 19;
    const CAP_SYS_NICE: u32 = 23;
    let caps = PROFILE.load(Ordering::Relaxed);
    if caps == UNCONFINED {
        return None;
    }
    let lacks = |c: u32| caps & (1 << c) == 0;
    let refused = match x86 {
        // uselib ustat sysfs _sysctl create_module get_kernel_syms query_module nfsservctl
        // getpmsg putpmsg afs_syscall tuxcall security vserver migrate_pages move_pages
        134 | 136 | 139 | 156 | 174 | 177 | 178 | 180..=185 | 236 | 256 | 279 => true,
        // add_key request_key keyctl, io_uring: without the profile, as a kernel built without them
        248..=250 | 425..=427 => true,
        // mbind set_mempolicy get_mempolicy set_mempolicy_home_node
        237..=239 | 450 => lacks(CAP_SYS_NICE),
        // kcmp pidfd_getfd process_madvise
        312 | 438 | 440 => lacks(CAP_SYS_PTRACE),
        // lookup_dcookie unshare setns lsm_get_self_attr lsm_set_self_attr lsm_list_modules
        212 | 272 | 308 | 459..=461 => lacks(CAP_SYS_ADMIN),
        // clone with a new namespace
        56 => args[0] & 0x7e02_0000 != 0 && lacks(CAP_SYS_ADMIN),
        // clone3, whose flags a filter cannot see: the C library goes on with clone
        435 => return lacks(CAP_SYS_ADMIN).then_some(ENOSYS),
        // personality
        135 => !matches!(args[0], 0 | 8 | 0x20000 | 0x20008 | 0xffff_ffff),
        // socket, by address family
        41 => {
            !matches!(args[0], 0..=2 | 7..=10 | 13..=18 | 21 | 22 | 24 | 26..=33 | 35 | 36 | 39 | 41..=45)
        }
        _ => false,
    };
    refused.then_some(EPERM)
}

pub enum Verdict {
    Allow,
    /// Skip the call, return -errno (0 = return 0).
    Errno(i32),
    /// Skip the call (rax = -ENOSYS) and force SIGSYS (si_errno = data).
    Trap(u16),
    /// End the process with this signal (SIGKILL in strict mode, else SIGSYS).
    Kill(i32),
}

/// PR_GET_SECCOMP and /proc's `Seccomp:`.
pub fn mode() -> u8 {
    let own = MODE.load(Ordering::Relaxed);
    let confined = PROFILE.load(Ordering::Relaxed) != UNCONFINED || CUSTOM.get().is_some();
    if own == 0 && confined { 2 } else { own }
}

/// `nr` is the number the program used (arm64 has its own), `x86` the same call's.
pub fn check(arm: bool, nr: u64, x86: u64, ip: u64, args: &[u64; 6]) -> Verdict {
    match own(arm, nr, x86, ip, args) {
        Verdict::Allow => profile(x86, args).map_or(Verdict::Allow, Verdict::Errno),
        v => v,
    }
}

/// What the program's own strict mode or filters say, and a custom profile.
fn own(arm: bool, nr: u64, x86: u64, ip: u64, args: &[u64; 6]) -> Verdict {
    let custom = CUSTOM.get().map(|c| c.2.ret(x86, args));
    let filtered = match MODE.load(Ordering::Relaxed) {
        0 => false,
        1 => {
            return if matches!(x86, 0 | 1 | 15 | 60) {
                Verdict::Allow
            } else {
                Verdict::Kill(9)
            };
        }
        _ => true,
    };
    // The most restrictive action of all filters wins (signed compare, as Linux).
    let mut ret = custom.unwrap_or(RET_ALLOW);
    if filtered {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&(nr as u32).to_le_bytes());
        let arch = if arm {
            AUDIT_ARCH_AARCH64
        } else {
            AUDIT_ARCH_X86_64
        };
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        data[8..16].copy_from_slice(&engine_cpu::cpu::shown_rip(ip).to_le_bytes());
        for (k, a) in args.iter().enumerate() {
            data[16 + 8 * k..24 + 8 * k].copy_from_slice(&a.to_le_bytes());
        }
        for f in FILTERS.read().unwrap().iter() {
            let r = run(f, &data);
            if ((r & ACTION) as i32) < ((ret & ACTION) as i32) {
                ret = r;
            }
        }
    }
    let d = (ret & 0xffff) as u16;
    match ret & ACTION {
        RET_ALLOW | RET_LOG => Verdict::Allow,
        RET_ERRNO => Verdict::Errno(i32::from(d).min(4095)),
        RET_TRAP => Verdict::Trap(d),
        RET_TRACE | RET_USER_NOTIF => Verdict::Errno(ENOSYS),
        _ => Verdict::Kill(31), // KILL_PROCESS, KILL_THREAD and unknown actions
    }
}

/// Runs a validated program over a seccomp_data.
fn run(prog: &[Insn], data: &[u8; 64]) -> u32 {
    let (mut a, mut x, mut mem) = (0u32, 0u32, [0u32; 16]);
    let mut pc = 0;
    loop {
        let i = prog[pc];
        pc += 1;
        let src = if i.code & 0x08 != 0 { x } else { i.k };
        match i.code & 7 {
            0 => {
                a = match i.code & 0xe0 {
                    0x00 => i.k,
                    0x20 => {
                        u32::from_le_bytes(data[i.k as usize..i.k as usize + 4].try_into().unwrap())
                    }
                    0x60 => mem[i.k as usize],
                    _ => 64, // LEN
                }
            }
            1 => {
                x = match i.code & 0xe0 {
                    0x00 => i.k,
                    0x60 => mem[i.k as usize],
                    _ => 64,
                }
            }
            2 => mem[i.k as usize] = a,
            3 => mem[i.k as usize] = x,
            4 => {
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(src),
                    0x10 => a.wrapping_sub(src),
                    0x20 => a.wrapping_mul(src),
                    0x30 if src == 0 => return 0,
                    0x30 => a / src,
                    0x40 => a | src,
                    0x50 => a & src,
                    0x60 => a.checked_shl(src).unwrap_or(0),
                    0x70 => a.checked_shr(src).unwrap_or(0),
                    0x80 => a.wrapping_neg(),
                    0x90 if src == 0 => return 0,
                    0x90 => a % src,
                    _ => a ^ src,
                }
            }
            5 => {
                let t = match i.code & 0xf0 {
                    0x00 => {
                        pc += i.k as usize;
                        continue;
                    }
                    0x10 => a == src,
                    0x20 => a > src,
                    0x30 => a >= src,
                    _ => a & src != 0,
                };
                pc += usize::from(if t { i.jt } else { i.jf });
            }
            6 => return if i.code & 0x18 == 0x10 { a } else { i.k },
            _ => {
                if i.code & 0xf8 == 0 {
                    x = a; // TAX
                } else {
                    a = x; // TXA
                }
            }
        }
    }
}

/// The checks of Linux's bpf_check_classic + seccomp_check_filter: only the
/// opcodes seccomp allows, in-range loads/memory/jumps, ends with RET.
fn validate(p: &[Insn]) -> bool {
    if p.is_empty() || p.len() > MAX_LEN || p[p.len() - 1].code & 7 != 6 {
        return false;
    }
    p.iter().enumerate().all(|(pc, i)| {
        let jump_ok = |off: usize| pc + 1 + off < p.len();
        match i.code {
            0x00 | 0x01 | 0x80 | 0x81 | 0x87 | 0x07 => true, // LD/LDX IMM, LD/LDX LEN, TXA, TAX
            0x20 => i.k < 64 && i.k % 4 == 0,                // LD W ABS
            0x60 | 0x61 | 0x02 | 0x03 => i.k < 16,           // LD/LDX MEM, ST, STX
            0x34 | 0x94 => i.k != 0,                         // DIV/MOD K
            0x04 | 0x14 | 0x24 | 0x44 | 0x54 | 0x64 | 0x74 | 0x84 | 0xa4 => true,
            0x0c | 0x1c | 0x2c | 0x3c | 0x4c | 0x5c | 0x6c | 0x7c | 0x9c | 0xac => true,
            0x05 => jump_ok(i.k as usize),
            0x15 | 0x25 | 0x35 | 0x45 | 0x1d | 0x2d | 0x3d | 0x4d => {
                jump_ok(i.jt as usize) && jump_ok(i.jf as usize)
            }
            0x06 | 0x16 => true,
            _ => false,
        }
    })
}

fn parse(b: &[u8]) -> Vec<Insn> {
    b.as_chunks::<8>()
        .0
        .iter()
        .map(|c| Insn {
            code: u16::from_le_bytes([c[0], c[1]]),
            jt: c[2],
            jf: c[3],
            k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
        })
        .collect()
}

/// SECCOMP_SET_MODE_FILTER with the raw sock_filter array `prog`.
pub fn install(prog: &[u8]) -> R<()> {
    let p = parse(prog);
    if !validate(&p) || MODE.load(Ordering::SeqCst) == 1 {
        return Err(EINVAL);
    }
    let mut f = FILTERS.write().unwrap();
    if f.iter().map(|x| x.len() + 4).sum::<usize>() + p.len() > MAX_TOTAL {
        return Err(ENOMEM);
    }
    f.push(Arc::new(p));
    MODE.store(2, Ordering::SeqCst);
    Ok(())
}

pub fn strict() -> R<()> {
    if mode() == 2 {
        return Err(EINVAL);
    }
    MODE.store(1, Ordering::SeqCst);
    Ok(())
}

/// seccomp(2) GET_ACTION_AVAIL: actions this implementation carries out.
pub fn action_avail(act: u32) -> R<()> {
    match act {
        RET_KILL_PROCESS | RET_KILL_THREAD | RET_TRAP | RET_ERRNO | RET_LOG | RET_ALLOW => Ok(()),
        _ => Err(EOPNOTSUPP),
    }
}

/// Fork snapshot: mode, the profile, then each filter as (len, sock_filter bytes).
pub fn save() -> Vec<u8> {
    let mut o = vec![MODE.load(Ordering::Relaxed)];
    o.extend(PROFILE.load(Ordering::Relaxed).to_le_bytes());
    let (caps, json) = CUSTOM.get().map_or((0, ""), |c| (c.0, c.1.as_str()));
    o.extend(caps.to_le_bytes());
    o.extend((json.len() as u32).to_le_bytes());
    o.extend(json.as_bytes());
    for f in FILTERS.read().unwrap().iter() {
        o.extend((f.len() as u32).to_le_bytes());
        for i in f.iter() {
            o.extend(i.code.to_le_bytes());
            o.extend([i.jt, i.jf]);
            o.extend(i.k.to_le_bytes());
        }
    }
    o
}

pub fn load(b: &[u8]) {
    let Some((&m, rest)) = b.split_first() else {
        return;
    };
    let Some((caps, rest)) = rest.split_first_chunk() else {
        return;
    };
    confine(u64::from_le_bytes(*caps));
    let Some((caps, rest)) = rest.split_first_chunk() else {
        return;
    };
    let Some((len, rest)) = rest.split_first_chunk() else {
        return;
    };
    let Some((json, mut rest)) = rest.split_at_checked(u32::from_le_bytes(*len) as usize) else {
        return;
    };
    if !json.is_empty() {
        // parsed before, by the parent
        let _ = confine_custom(&String::from_utf8_lossy(json), u64::from_le_bytes(*caps));
    }
    let mut f = FILTERS.write().unwrap();
    while rest.len() >= 4 {
        let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize * 8;
        let Some(body) = rest.get(4..4 + n) else {
            break;
        };
        f.push(Arc::new(parse(body)));
        rest = &rest[4 + n..];
    }
    MODE.store(m, Ordering::SeqCst);
}

/// SECCOMP_SET_MODE_FILTER (seccomp(2) and PR_SET_SECCOMP): needs no_new_privs or
/// CAP_SYS_ADMIN; `uprog` is a struct sock_fprog.
pub(crate) fn seccomp_filter(p: &Process, flags: u64, uprog: u64) -> R<Flow> {
    // TSYNC, LOG, SPEC_ALLOW, TSYNC_ESRCH; NEW_LISTENER (8) is not supported
    if flags & !(1 | 2 | 4 | 16) != 0 {
        return Err(EINVAL);
    }
    let m = &p.mem;
    let len = read_val::<u16>(m, uprog)? as usize;
    let ptr = read_val::<u64>(m, uprog + 8)?;
    if len == 0 || len > 4096 {
        return Err(EINVAL);
    }
    let caps = p.cred.lock().unwrap().caps;
    if !caps.nnp && caps.eff & (1 << 21) == 0 {
        return Err(EACCES);
    }
    let prog = crate::guest::copy(m, ptr, len * 8)?;
    crate::seccomp::install(&prog)?;
    crate::proctab::update(p);
    ok(0)
}

/// Strict mode allows no call that would read `Seccomp:` back, but others may.
pub(crate) fn seccomp_strict(p: &Process) -> R<Flow> {
    crate::seccomp::strict()?;
    crate::proctab::update(p);
    ok(0)
}

/// seccomp(op, flags, args): strict, filter, GET_ACTION_AVAIL, GET_NOTIF_SIZES
pub(crate) fn sys_seccomp(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    match a[0] {
        0 if a[1] != 0 || a[2] != 0 => Err(EINVAL),
        0 => seccomp_strict(p),
        1 => seccomp_filter(p, a[1], a[2]),
        2 if a[1] != 0 => Err(EINVAL),
        2 => crate::seccomp::action_avail(read_val::<u32>(m, a[2])?).map(|_| Flow::Ret(0)),
        3 if a[1] != 0 => Err(EINVAL),
        3 => {
            write(m, a[2], &[80, 0, 24, 0, 64, 0])?; // seccomp_notif / _resp / data sizes
            ok(0)
        }
        _ => Err(EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
        Insn { code, jt, jf, k }
    }

    #[test]
    fn libseccomp_style_filter() {
        // arch check, then: getpid -> ERRNO(1), uname -> TRAP, kill everything else but write
        let p = vec![
            i(0x20, 0, 0, 4),
            i(0x15, 1, 0, AUDIT_ARCH_X86_64),
            i(0x06, 0, 0, RET_KILL_PROCESS),
            i(0x20, 0, 0, 0),
            i(0x15, 0, 1, 39),
            i(0x06, 0, 0, RET_ERRNO | 1),
            i(0x15, 0, 1, 63),
            i(0x06, 0, 0, RET_TRAP | 7),
            i(0x15, 0, 1, 1),
            i(0x06, 0, 0, RET_ALLOW),
            i(0x06, 0, 0, RET_KILL_THREAD),
        ];
        assert!(validate(&p));
        let d = |nr: u32| {
            let mut b = [0u8; 64];
            b[..4].copy_from_slice(&nr.to_le_bytes());
            b[4..8].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
            b
        };
        assert_eq!(run(&p, &d(39)), RET_ERRNO | 1);
        assert_eq!(run(&p, &d(63)), RET_TRAP | 7);
        assert_eq!(run(&p, &d(1)), RET_ALLOW);
        assert_eq!(run(&p, &d(2)), RET_KILL_THREAD);
        // ALU + memory + TAX/TXA: A = (nr + 3) * 2 stored, reloaded through X
        let q = vec![
            i(0x20, 0, 0, 0),
            i(0x04, 0, 0, 3),
            i(0x24, 0, 0, 2),
            i(0x02, 0, 0, 5),
            i(0x00, 0, 0, 0),
            i(0x61, 0, 0, 5),
            i(0x87, 0, 0, 0),
            i(0x16, 0, 0, 0),
        ];
        assert!(validate(&q));
        assert_eq!(run(&q, &d(10)), 26);
    }

    #[test]
    fn rejects_bad_programs() {
        assert!(!validate(&[]));
        assert!(!validate(&[i(0x20, 0, 0, 4)])); // no RET at the end
        assert!(!validate(&[i(0x20, 0, 0, 64), i(0x06, 0, 0, 0)])); // load past seccomp_data
        assert!(!validate(&[i(0x15, 5, 0, 1), i(0x06, 0, 0, 0)])); // jump out of range
        assert!(!validate(&[i(0x34, 0, 0, 0), i(0x06, 0, 0, 0)])); // div by constant 0
        assert!(!validate(&[i(0x28, 0, 0, 0), i(0x06, 0, 0, 0)])); // LD H ABS (not allowed)
    }
}
