//! What the system says about itself: uname, sysinfo; and getrandom.
use crate::guest::{fill, write_val};
use crate::sys::ok;
use crate::vfs::getrandom;
use crate::{Flow, Process, R};
use engine_abi::{Sysinfo, Utsname};
use std::sync::Arc;

pub(crate) fn sys_uname(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let mut u = Utsname {
        sysname: [0; 65],
        nodename: [0; 65],
        release: [0; 65],
        version: [0; 65],
        machine: [0; 65],
        domainname: [0; 65],
    };
    let node = crate::procfs::uts_name(&p.hostname);
    for (dst, src) in [
        (&mut u.sysname, &b"Linux"[..]),
        (&mut u.nodename, &node[..node.len().min(64)]),
        (&mut u.release, b"6.6.0-winlinux"),
        (&mut u.version, b"#1 SMP PREEMPT_DYNAMIC winlinux"),
        (&mut u.machine, crate::arm64::machine()),
        (&mut u.domainname, b"(none)"),
    ] {
        dst[..src.len()].copy_from_slice(src);
    }
    write_val(m, a[0], &u)?;
    ok(0)
}

pub(crate) fn sys_sysinfo(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    // same source as /proc/meminfo and /proc/uptime
    let (total, _, free, swap, swap_free) = crate::vfs::host_mem();
    let si = Sysinfo {
        // a started second counts, as in the kernel
        uptime: crate::timer::mono().as_secs_f64().ceil() as i64,
        totalram: total,
        freeram: free,
        totalswap: swap,
        freeswap: swap_free,
        procs: crate::proctab::list()
            .iter()
            .map(|i| i.threads.max(1))
            .sum::<u32>()
            .max(1) as u16,
        mem_unit: 1,
        ..Default::default()
    };
    write_val(m, a[0], &si)?;
    ok(0)
}

pub(crate) fn sys_getrandom(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let n = a[1].min(1 << 25) as usize;
    ok(fill(m, a[0], n, false, |b| {
        getrandom(b);
        Ok(b.len())
    })?)
}
