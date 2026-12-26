//! System-wide /proc files with the kernel's exact formats: cpuinfo (CPUID), stat and
//! uptime (per-CPU times), cgroups, sys/** (read-only sysctl table), net/{tcp,tcp6,
//! udp,udp6} (the container's own sockets from the host TCP/UDP tables; the rest of net/ is in
//! procnet.rs).
use crate::vfs::{VNode, getrandom, now_secs};
use core::arch::x86_64::{__cpuid, __cpuid_count};

pub const OSRELEASE: &str = "6.6.0-winlinux";

/// Per-CPU [idle, kernel (incl. idle), user, dpc, interrupt] in 100 ns units.
fn cpu_times() -> Vec<[i64; 5]> {
    use windows_sys::Wdk::System::SystemInformation::*;
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut buf = vec![[0i64; 6]; n];
    let mut len = 0u32;
    // SAFETY: SystemProcessorPerformanceInformation fills one 48-byte record
    // (idle, kernel, user, dpc, interrupt, count) per CPU into our buffer.
    let st = unsafe {
        NtQuerySystemInformation(
            SystemProcessorPerformanceInformation,
            buf.as_mut_ptr().cast(),
            (n * 48) as u32,
            &mut len,
        )
    };
    if st < 0 {
        return vec![[0; 5]; n];
    }
    buf.truncate(len as usize / 48);
    buf.iter().map(|r| [r[0], r[1], r[2], r[3], r[4]]).collect()
}

fn uptime_secs() -> f64 {
    crate::timer::mono().as_secs_f64()
}

/// /proc/uptime: uptime and summed idle time of all CPUs.
pub fn uptime() -> Vec<u8> {
    let idle: i64 = cpu_times().iter().map(|c| c[0]).sum();
    format!("{:.2} {:.2}\n", uptime_secs(), idle as f64 / 1e7).into_bytes()
}

/// /proc/stat in USER_HZ (100) ticks; btime agrees with /proc/uptime.
pub fn stat() -> Vec<u8> {
    let cpus = cpu_times();
    let line = |name: &str, c: [i64; 5]| {
        let t = |v: i64| v.max(0) / 100_000;
        let [idle, kern, user, dpc, irq] = c;
        format!(
            "{name} {} 0 {} {} 0 {} {} 0 0 0\n",
            t(user),
            t(kern - idle - dpc - irq),
            t(idle),
            t(irq),
            t(dpc)
        )
    };
    let total = cpus.iter().fold([0i64; 5], |mut a, c| {
        for (x, y) in a.iter_mut().zip(c) {
            *x += y;
        }
        a
    });
    let mut s = line("cpu ", total);
    for (i, c) in cpus.iter().enumerate() {
        s += &line(&format!("cpu{i}"), *c);
    }
    let procs = crate::proctab::list();
    s += &format!(
        "intr 0\nctxt 0\nbtime {}\nprocesses {}\nprocs_running 1\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n",
        now_secs() - uptime_secs() as i64,
        procs.len().max(1)
    );
    s.into_bytes()
}

pub const CGROUPS: &str = "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpuset\t0\t1\t1\ncpu\t0\t1\t1\n\
cpuacct\t0\t1\t1\nblkio\t0\t1\t1\nmemory\t0\t1\t1\ndevices\t0\t1\t1\nfreezer\t0\t1\t1\nnet_cls\t0\t1\t1\n\
perf_event\t0\t1\t1\nnet_prio\t0\t1\t1\nhugetlb\t0\t1\t1\npids\t0\t1\t1\nrdma\t0\t1\t1\nmisc\t0\t1\t1\n";

fn uuid(b: [u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}\n",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Read-only sysctl values of a stock Docker host (kernel 6.x defaults).
/// shortcut: writes fail (files are 0444); `sysctl -w` needs a writable table.
/// `--hostname`, for this process and everything it forks.
pub const UTS_ENV: &str = "WINLINUX_HOSTNAME";

/// The hostname the guest sees: `--hostname`, else the container id `id`.
pub fn uts_name(id: &[u8]) -> Vec<u8> {
    std::env::var(UTS_ENV).map_or_else(|_| id.to_vec(), String::into_bytes)
}

fn sysctl(key: &str, hostname: &[u8]) -> Option<String> {
    Some(
        match key {
            "kernel/hostname" => String::from_utf8_lossy(&uts_name(hostname)).into_owned(),
            "kernel/domainname" => "(none)".into(),
            "kernel/ostype" => "Linux".into(),
            "kernel/osrelease" => OSRELEASE.into(),
            "kernel/version" => "#1 SMP PREEMPT_DYNAMIC winlinux".into(),
            // the guest's: what uname says, for filebeat and others that ask here
            "kernel/arch" if engine_cpu::a64::active() => "aarch64".into(),
            "kernel/arch" => "x86_64".into(),
            "kernel/pid_max" => "4194304".into(),
            "kernel/threads-max" => "126877".into(),
            "kernel/cap_last_cap" => crate::CAP_LAST.to_string(),
            "kernel/ngroups_max" => "65536".into(),
            "kernel/overflowuid" | "kernel/overflowgid" => "65534".into(),
            "kernel/shmmax" | "kernel/shmall" => crate::sysvshm::MAX.to_string(),
            "kernel/shmmni" => crate::sysvshm::SEGS.to_string(),
            "kernel/sem" => format!(
                "32000\t{}\t500\t{}",
                crate::sysvipc::SEMS,
                crate::sysvipc::SETS
            ),
            "kernel/msgmax" => "8192".into(),
            "kernel/msgmnb" => "16384".into(),
            "kernel/msgmni" => crate::sysvipc::QUEUES.to_string(),
            "kernel/printk" => "4\t4\t1\t7".into(),
            "kernel/tainted" | "kernel/panic" => "0".into(),
            "kernel/core_pattern" => "core".into(),
            "kernel/randomize_va_space" => "2".into(),
            "kernel/perf_event_paranoid" => "4".into(),
            "kernel/kptr_restrict" | "kernel/dmesg_restrict" => "1".into(),
            "kernel/yama/ptrace_scope" => "1".into(),
            "kernel/unprivileged_bpf_disabled" => "2".into(),
            "kernel/sched_rt_period_us" => "1000000".into(),
            "kernel/sched_rt_runtime_us" => "950000".into(),
            "kernel/keys/maxkeys" => "200".into(),
            "kernel/keys/maxbytes" => "20000".into(),
            "user/max_user_namespaces" => "126877".into(),
            "vm/mmap_min_addr" => "65536".into(),
            "vm/nr_hugepages" => "0".into(),
            "fs/suid_dumpable" => "0".into(),
            "fs/protected_hardlinks" | "fs/protected_symlinks" => "1".into(),
            "fs/protected_fifos" => "1".into(),
            "fs/protected_regular" => "2".into(),
            "fs/lease-break-time" => "45".into(),
            "kernel/random/uuid" => {
                let mut b = [0u8; 16];
                getrandom(&mut b);
                b[6] = b[6] & 0x0f | 0x40;
                b[8] = b[8] & 0x3f | 0x80;
                return Some(uuid(b));
            }
            "kernel/random/boot_id" => {
                // stable for this boot: derived from the boot time
                let boot = (now_secs() - uptime_secs() as i64) as u64 / 2;
                let h = boot.wrapping_mul(0x9e3779b97f4a7c15);
                let mut b = [h.to_le_bytes(), (!h).rotate_left(17).to_le_bytes()].concat();
                b[6] = b[6] & 0x0f | 0x40;
                b[8] = b[8] & 0x3f | 0x80;
                return Some(uuid(b.try_into().unwrap()));
            }
            "kernel/random/entropy_avail" | "kernel/random/poolsize" => "256".into(),
            "vm/overcommit_memory" => "1".into(), // avoids Redis' warning; see HANDOFF
            "vm/overcommit_ratio" => "50".into(),
            "vm/max_map_count" => "262144".into(),
            "vm/swappiness" => "60".into(),
            "vm/min_free_kbytes" => "67584".into(),
            "vm/dirty_ratio" => "20".into(),
            "vm/dirty_background_ratio" => "10".into(),
            "vm/vfs_cache_pressure" => "100".into(),
            "net/core/somaxconn" => "4096".into(),
            "net/core/rmem_max" | "net/core/wmem_max" => "212992".into(),
            "net/ipv4/ip_local_port_range" => "32768\t60999".into(),
            // as Docker sets them: every port and ping are for everybody
            "net/ipv4/ip_unprivileged_port_start" => "0".into(),
            "net/ipv4/ping_group_range" => "0\t2147483647".into(),
            "net/ipv4/ip_forward" => "1".into(),
            "net/ipv4/tcp_syncookies" | "net/ipv4/tcp_timestamps" => "1".into(),
            "net/ipv4/tcp_fastopen" => "1".into(),
            "net/ipv4/conf/all/forwarding" | "net/ipv4/conf/default/forwarding" => "1".into(),
            "net/ipv4/conf/eth0/forwarding" | "net/ipv4/conf/lo/forwarding" => "1".into(),
            "kernel/task_delayacct" | "vm/zone_reclaim_mode" => "0".into(),
            "net/ipv4/tcp_fin_timeout" => "60".into(),
            "net/ipv4/tcp_keepalive_time" => "7200".into(),
            "net/ipv6/conf/all/disable_ipv6" => "0".into(),
            "fs/file-max" => "9223372036854775807".into(),
            "fs/file-nr" => "1024\t0\t9223372036854775807".into(),
            "fs/nr_open" => crate::rlimit::NR_OPEN.to_string(),
            "fs/pipe-max-size" => "1048576".into(),
            "fs/pipe-user-pages-soft" => "16384".into(),
            "fs/pipe-user-pages-hard" => "0".into(),
            "fs/aio-max-nr" => "65536".into(),
            "fs/aio-nr" => "0".into(), // shortcut: not counted
            "fs/mqueue/msg_max" | "fs/mqueue/msg_default" => "10".into(),
            "fs/mqueue/msgsize_max" | "fs/mqueue/msgsize_default" => "8192".into(),
            "fs/mqueue/queues_max" => "256".into(),
            "fs/inotify/max_user_watches" => "1048576".into(),
            "fs/inotify/max_user_instances" => "128".into(),
            "fs/inotify/max_queued_events" => "16384".into(),
            _ => return None,
        } + "\n",
    )
}

const SYSCTL_KEYS: &[&str] = &[
    "kernel/hostname",
    "kernel/domainname",
    "kernel/ostype",
    "kernel/osrelease",
    "kernel/version",
    "kernel/arch",
    "kernel/pid_max",
    "kernel/threads-max",
    "kernel/cap_last_cap",
    "kernel/ngroups_max",
    "kernel/overflowuid",
    "kernel/overflowgid",
    "kernel/shmmax",
    "kernel/shmall",
    "kernel/shmmni",
    "kernel/sem",
    "kernel/msgmax",
    "kernel/msgmnb",
    "kernel/msgmni",
    "kernel/printk",
    "kernel/tainted",
    "kernel/panic",
    "kernel/core_pattern",
    "kernel/randomize_va_space",
    "kernel/perf_event_paranoid",
    "kernel/kptr_restrict",
    "kernel/dmesg_restrict",
    "kernel/yama/ptrace_scope",
    "kernel/unprivileged_bpf_disabled",
    "kernel/sched_rt_period_us",
    "kernel/sched_rt_runtime_us",
    "kernel/keys/maxkeys",
    "kernel/keys/maxbytes",
    "user/max_user_namespaces",
    "vm/mmap_min_addr",
    "vm/nr_hugepages",
    "fs/suid_dumpable",
    "fs/protected_hardlinks",
    "fs/protected_symlinks",
    "fs/protected_fifos",
    "fs/protected_regular",
    "fs/lease-break-time",
    "kernel/random/uuid",
    "kernel/random/boot_id",
    "kernel/random/entropy_avail",
    "kernel/random/poolsize",
    "vm/overcommit_memory",
    "vm/overcommit_ratio",
    "vm/max_map_count",
    "vm/swappiness",
    "vm/min_free_kbytes",
    "vm/dirty_ratio",
    "vm/dirty_background_ratio",
    "vm/vfs_cache_pressure",
    "net/core/somaxconn",
    "net/core/rmem_max",
    "net/core/wmem_max",
    "net/ipv4/ip_local_port_range",
    "net/ipv4/ip_unprivileged_port_start",
    "net/ipv4/ping_group_range",
    "net/ipv4/ip_forward",
    "net/ipv4/tcp_syncookies",
    "net/ipv4/tcp_timestamps",
    "net/ipv4/tcp_fastopen",
    "net/ipv4/conf/all/forwarding",
    "net/ipv4/conf/default/forwarding",
    "net/ipv4/conf/eth0/forwarding",
    "net/ipv4/conf/lo/forwarding",
    "kernel/task_delayacct",
    "vm/zone_reclaim_mode",
    "net/ipv4/tcp_fin_timeout",
    "net/ipv4/tcp_keepalive_time",
    "net/ipv6/conf/all/disable_ipv6",
    "fs/mqueue/msg_max",
    "fs/mqueue/msg_default",
    "fs/mqueue/msgsize_max",
    "fs/mqueue/msgsize_default",
    "fs/mqueue/queues_max",
    "fs/file-max",
    "fs/file-nr",
    "fs/nr_open",
    "fs/pipe-max-size",
    "fs/pipe-user-pages-soft",
    "fs/pipe-user-pages-hard",
    "fs/aio-max-nr",
    "fs/aio-nr",
    "fs/inotify/max_user_watches",
    "fs/inotify/max_user_instances",
    "fs/inotify/max_queued_events",
];

/// /proc/sys/<rest>: a value file or a directory of the table's next components.
pub fn sys(rest: &[&[u8]], hostname: &[u8]) -> Option<VNode> {
    let key = rest
        .iter()
        .map(|c| String::from_utf8_lossy(c))
        .collect::<Vec<_>>()
        .join("/");
    if let Some(v) = sysctl(&key, hostname) {
        return Some(VNode::File(v.into_bytes()));
    }
    listing(&key, SYSCTL_KEYS.iter().copied())
}

/// The directory `key` of a tree given by the paths of its files.
fn listing<'a>(key: &str, files: impl Iterator<Item = &'a str>) -> Option<VNode> {
    let prefix = match key {
        "" => String::new(),
        k => format!("{k}/"),
    };
    let mut names: Vec<(Vec<u8>, u8)> = Vec::new();
    for k in files.filter_map(|k| k.strip_prefix(&prefix)) {
        if k.is_empty() {
            return Some(VNode::Dir(names)); // "dir/": an empty directory
        }
        let (name, t) = match k.split_once('/') {
            Some((d, _)) => (d, 4),
            None => (k, 8),
        };
        if !names.iter().any(|(n, _)| n == name.as_bytes()) {
            names.push((name.as_bytes().to_vec(), t));
        }
    }
    (!names.is_empty()).then_some(VNode::Dir(names))
}

/// CPUs as sysfs lists them: "0-3,8".
fn cpu_list(cpus: &[usize]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut k = 0;
    while k < cpus.len() {
        let from = cpus[k];
        while k + 1 < cpus.len() && cpus[k + 1] == cpus[k] + 1 {
            k += 1;
        }
        out.push(match cpus[k] {
            to if to == from => from.to_string(),
            to => format!("{from}-{to}"),
        });
        k += 1;
    }
    out.join(",") + "\n"
}

/// CPUs of a machine with `n` as sysfs masks them: 32 bits a group, the highest first.
fn cpu_mask(cpus: &[usize], n: usize) -> String {
    let words: Vec<String> = (0..n.div_ceil(32))
        .rev()
        .map(|w| {
            let bits = cpus.iter().filter(|&&c| c / 32 == w);
            let width = if n >= 32 { 8 } else { n.div_ceil(4) };
            format!("{:0width$x}", bits.fold(0u32, |m, c| m | 1 << (c % 32)))
        })
        .collect();
    words.join(",") + "\n"
}

/// A cache of the processor: what a directory `cpu*/cache/index*` says about it.
struct Cache {
    level: u8,
    /// In the order of Linux's directories: Data, Instruction, Unified.
    kind: (u8, &'static str),
    /// Bytes of the cache and of a line, and ways: 0 = not said, or fully associative.
    size: u32,
    line: u16,
    ways: u8,
    cpus: Vec<usize>,
}

/// The caches of CPUs 0..n as Windows tells them, the lowest level first; empty if it does
/// not tell.
fn caches(n: usize) -> Vec<Cache> {
    use windows_sys::Win32::System::SystemInformation::*;
    let mut all: Vec<Cache> = processors()
        .iter()
        .filter(|r| r.Relationship == RelationCache)
        .filter_map(|r| {
            // SAFETY: the Cache arm is the active one for RelationCache records.
            let c = unsafe { r.Anonymous.Cache };
            #[allow(non_upper_case_globals)] // Windows names them so
            let kind = match c.Type {
                CacheData => (0, "Data"),
                CacheInstruction => (1, "Instruction"),
                CacheUnified => (2, "Unified"),
                _ => return None,
            };
            let cpus: Vec<usize> = (0..n.min(usize::BITS as usize))
                .filter(|&c| r.ProcessorMask >> c & 1 != 0)
                .collect();
            // CACHE_FULLY_ASSOCIATIVE
            let ways = if c.Associativity == 0xff {
                0
            } else {
                c.Associativity
            };
            (!cpus.is_empty()).then_some(Cache {
                level: c.Level,
                kind,
                size: c.Size,
                line: c.LineSize,
                ways,
                cpus,
            })
        })
        .collect();
    all.sort_by_key(|c| (c.level, c.kind.0, c.cpus[0]));
    all
}

/// The files of `cpu`'s cache directories, under `at`; `n` CPUs in all.
fn cache_files(all: &[Cache], cpu: usize, n: usize, at: &str, add: &mut impl FnMut(String, &str)) {
    let mine = all.iter().filter(|c| c.cpus.contains(&cpu));
    for (index, c) in mine.enumerate() {
        // among those of its level and type
        let id = all
            .iter()
            .filter(|o| (o.level, o.kind) == (c.level, c.kind) && o.cpus[0] < c.cpus[0])
            .count();
        let mut file =
            |name: &str, v: String| add(format!("{at}/index{index}/{name}"), &(v + "\n"));
        file("level", c.level.to_string());
        file("type", c.kind.1.into());
        file("id", id.to_string());
        file("shared_cpu_list", cpu_list(&c.cpus).trim_end().into());
        file("shared_cpu_map", cpu_mask(&c.cpus, n).trim_end().into());
        if c.size > 0 {
            file("size", format!("{}K", c.size / 1024));
        }
        if c.line > 0 {
            file("coherency_line_size", c.line.to_string());
        }
        if c.ways > 0 {
            file("ways_of_associativity", c.ways.to_string());
        }
        if c.size > 0 && c.line > 0 && c.ways > 0 {
            // Windows knows of no partitions of a line: then the sets follow from the size
            file("physical_line_partition", "1".into());
            let sets = c.size / c.line as u32 / c.ways as u32;
            file("number_of_sets", sets.to_string());
        }
        add(format!("{at}/index{index}/uevent"), "");
    }
}

/// /sys but /sys/fs: CPUs and their caches, the memory node, huge pages and network
/// interfaces, which C libraries, language runtimes and monitoring agents read.
/// shortcut: one package and one node, no frequency directories.
pub fn sysfs(rest: &[&[u8]]) -> Option<VNode> {
    let key = rest
        .iter()
        .map(|c| String::from_utf8_lossy(c))
        .collect::<Vec<_>>()
        .join("/");
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let all: Vec<usize> = (0..n).collect();
    let (list, mask) = (cpu_list(&all), cpu_mask(&all, n));
    let mut f: Vec<(String, String)> = Vec::new();
    let mut add = |k: String, v: &str| f.push((k, v.to_string()));
    let cpu = "devices/system/cpu";
    for (k, v) in [
        ("online", &*list),
        ("possible", &list),
        ("present", &list),
        ("offline", "\n"),
        ("isolated", "\n"),
        ("kernel_max", "8191\n"),
    ] {
        add(format!("{cpu}/{k}"), v);
    }
    let core_of = topology(n).1;
    let caches = caches(n);
    for (i, core) in core_of.iter().enumerate() {
        let twins: Vec<usize> = all
            .iter()
            .copied()
            .filter(|&c| core_of[c] == *core)
            .collect();
        let (tl, tm) = (cpu_list(&twins), cpu_mask(&twins, n));
        if i > 0 {
            add(format!("{cpu}/cpu{i}/online"), "1\n");
        }
        for (k, v) in [
            ("core_id", &*format!("{core}\n")),
            ("physical_package_id", "0\n"),
            ("die_id", "0\n"),
            ("core_cpus", &tm),
            ("core_cpus_list", &tl),
            ("thread_siblings", &tm),
            ("thread_siblings_list", &tl),
            ("core_siblings", &mask),
            ("core_siblings_list", &list),
            ("package_cpus", &mask),
            ("package_cpus_list", &list),
            // one die in the package
            ("die_cpus", &mask),
            ("die_cpus_list", &list),
        ] {
            add(format!("{cpu}/cpu{i}/topology/{k}"), v);
        }
        // the CPUs of a cluster are those of one second-level cache
        if let Some(l2) = caches.iter().find(|c| c.level == 2 && c.cpus.contains(&i)) {
            add(
                format!("{cpu}/cpu{i}/topology/cluster_cpus"),
                &cpu_mask(&l2.cpus, n),
            );
            add(
                format!("{cpu}/cpu{i}/topology/cluster_cpus_list"),
                &cpu_list(&l2.cpus),
            );
        }
        // many files: only for the CPU that is asked about
        let own = format!("{cpu}/cpu{i}");
        if key
            .strip_prefix(&own)
            .is_some_and(|k| k.is_empty() || k.starts_with('/'))
            && caches.iter().any(|c| c.cpus.contains(&i))
        {
            let at = format!("{own}/cache");
            cache_files(&caches, i, n, &at, &mut add);
            add(format!("{at}/uevent"), "");
        }
    }
    let node = "devices/system/node";
    for k in [
        "online",
        "possible",
        "has_cpu",
        "has_memory",
        "has_normal_memory",
    ] {
        add(format!("{node}/{k}"), "0\n");
    }
    let (total, _, free, ..) = crate::vfs::host_mem();
    let used = total.saturating_sub(free);
    let mem = format!(
        "Node 0 MemTotal:       {:8} kB\nNode 0 MemFree:        {:8} kB\nNode 0 MemUsed:        {:8} kB\n",
        total / 1024,
        free / 1024,
        used / 1024
    );
    for (k, v) in [
        ("cpulist", &*list),
        ("cpumap", &mask),
        ("distance", "10\n"),
        ("meminfo", &mem),
    ] {
        add(format!("{node}/node0/{k}"), v);
    }
    for at in ["kernel/mm".to_string(), format!("{node}/node0")] {
        for (size, k) in [2048, 1048576].iter().flat_map(|s| HUGE.map(|k| (s, k))) {
            add(format!("{at}/hugepages/hugepages-{size}kB/{k}"), "0\n");
        }
    }
    let clock = "devices/system/clocksource/clocksource0";
    add(format!("{clock}/current_clocksource"), "tsc\n");
    add(format!("{clock}/available_clocksource"), "tsc\n");
    for dir in [
        "block/",
        "bus/dax/devices/",
        "bus/pci/devices/",
        "class/block/",
        "dev/block/",
        "dev/char/",
        "module/",
    ] {
        add(dir.into(), "");
    }
    let huge = "kernel/mm/transparent_hugepage";
    for (k, v) in [
        ("enabled", "always madvise [never]\n"),
        ("defrag", "always defer defer+madvise madvise [never]\n"),
        ("hpage_pmd_size", "2097152\n"),
        (
            "shmem_enabled",
            "always within_size advise [never] deny force\n",
        ),
    ] {
        add(format!("{huge}/{k}"), v);
    }
    if key.is_empty() || key.starts_with("class") {
        for i in crate::netlink::ifaces() {
            let mac: Vec<String> = match i.mac.is_empty() {
                true => vec!["00".into(); 6],
                false => i.mac.iter().map(|b| format!("{b:02x}")).collect(),
            };
            let up = if i.loopback { "unknown\n" } else { "up\n" };
            for (k, v) in crate::procnet::attributes(&i) {
                add(format!("class/net/{}/{k}", i.name), &v);
            }
            for (k, v) in [
                ("address", &*format!("{}\n", mac.join(":"))),
                ("carrier", "1\n"),
                ("flags", &format!("{:#x}\n", i.flags & 0xffff)),
                ("ifindex", &format!("{}\n", i.index)),
                ("mtu", &format!("{}\n", i.mtu)),
                ("operstate", up),
                ("type", if i.loopback { "772\n" } else { "1\n" }),
            ] {
                add(format!("class/net/{}/{k}", i.name), v);
            }
        }
    }
    let node_of = |c: usize| format!("{cpu}/cpu{c}/node0");
    let cpu_of = |c: usize| format!("{node}/node0/cpu{c}");
    for c in all {
        if key == node_of(c) {
            return Some(VNode::Symlink(b"../../node/node0".to_vec()));
        }
        if key == cpu_of(c) {
            return Some(VNode::Symlink(format!("../../cpu/cpu{c}").into_bytes()));
        }
    }
    if let Some((_, v)) = f.iter().find(|(k, _)| *k == key) {
        return Some(VNode::File(v.clone().into_bytes()));
    }
    let mut found = listing(&key, f.iter().map(|(k, _)| k.as_str()));
    if let Some(VNode::Dir(names)) = &mut found {
        if key == format!("{node}/node0") {
            names.extend((0..n).map(|c| (format!("cpu{c}").into_bytes(), 10)));
        } else if key
            .strip_prefix(&format!("{cpu}/cpu"))
            .is_some_and(|k| k.parse::<u32>().is_ok())
        {
            names.push((b"node0".to_vec(), 10));
        }
    }
    found
}

/// What there is of huge pages of each size: none.
const HUGE: [&str; 5] = [
    "nr_hugepages",
    "free_hugepages",
    "resv_hugepages",
    "surplus_hugepages",
    "nr_overcommit_hugepages",
];

/// Nobody ever waits here. shortcut: true of nothing, but a monitor is content.
pub const PRESSURE: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

/// Files of /proc itself that never change here.
pub fn fixed(name: &[u8]) -> Option<&'static str> {
    Some(match name {
        b"cmdline" => "BOOT_IMAGE=/boot/vmlinuz root=/dev/sda1 ro quiet\n",
        b"devices" => {
            "Character devices:\n  1 mem\n  5 /dev/tty\n  5 /dev/console\n  5 /dev/ptmx\n\
             136 pts\n\nBlock devices:\n  8 sd\n"
        }
        // the last three as Docker masks them
        b"diskstats" | b"locks" | b"misc" | b"modules" | b"interrupts" | b"keys"
        | b"timer_list" => "",
        b"partitions" => "major minor  #blocks  name\n\n",
        b"swaps" => "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        b"vmstat" => {
            "pgpgin 0\npgpgout 0\npswpin 0\npswpout 0\npgfault 0\npgmajfault 0\noom_kill 0\n"
        }
        _ => return None,
    })
}

/// Raw host table from GetExtendedTcpTable/GetExtendedUdpTable.
fn host_table(tcp: bool, af: u32) -> Vec<u8> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        // SAFETY: size query / fill into a buffer of `size` bytes (u64-aligned).
        let r = unsafe {
            let p = buf.as_mut_ptr().cast();
            if tcp {
                GetExtendedTcpTable(p, &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(p, &mut size, 0, af, UDP_TABLE_OWNER_PID, 0)
            }
        };
        if r == 0 {
            let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_le_bytes()).collect();
            return bytes[..size as usize].to_vec();
        }
        buf = vec![0; (size as usize).div_ceil(8) + 1];
    }
    Vec::new()
}

/// Does a socket of this machine get the datagrams to `a` (Windows side)?
pub(crate) fn has_datagrams(a: &[u8]) -> bool {
    let port = [a[2], a[3], 0, 0];
    let ip = crate::bridge::ip_of(a);
    // rows: {address, port, pid} and {address, scope, port, pid}
    let (four, six) = (host_table(false, 2), host_table(false, 23));
    let (four, six) = (four.get(4..), six.get(4..));
    let v4 = ip.is_some()
        && (four.unwrap_or_default().as_chunks::<12>().0.iter()).any(|r| {
            r[4..8] == port && (r[..4] == [0; 4] || ip.is_some_and(|i| r[..4] == i.octets()))
        });
    v4 || (six.unwrap_or_default().as_chunks::<28>().0.iter())
        .any(|r| r[20..24] == port && (r[..16] == [0; 16] || a.get(8..24) == Some(&r[..16])))
}

/// Does a socket of this machine listen at `a` (Windows side)?
pub(crate) fn listens(a: &[u8]) -> bool {
    let port = [a[2], a[3], 0, 0];
    let v4: [u8; 4] = match a.len() {
        ..24 => a[4..8].try_into().unwrap(),
        _ => a[20..24].try_into().unwrap(),
    };
    let is_v4 = a.len() < 24 || a[18..20] == [0xff, 0xff];
    // rows: {state, address, port, ...} and {address, scope, port, ..., state, pid}
    let t = host_table(true, 2);
    let four = t
        .get(4..)
        .unwrap_or_default()
        .as_chunks::<24>()
        .0
        .iter()
        .any(|r| r[0] == 2 && r[8..12] == port && is_v4 && (r[4..8] == v4 || r[4..8] == [0; 4]));
    let t = host_table(true, 23);
    four || t
        .get(4..)
        .unwrap_or_default()
        .as_chunks::<56>()
        .0
        .iter()
        .any(|r| {
            r[48] == 2
                && r[20..24] == port
                && (r[..16] == [0; 16] || a.get(8..24) == Some(&r[..16]))
        })
}

/// Does a socket of this container listen on the port of `a` (Windows side) so that Linux would
/// not let another one have `a`: on all addresses, or `a` is for all? Windows lets it.
/// shortcut: IPv4 next to `::` is not seen, as the table does not say which `::` is IPv6 only.
pub(crate) fn clashes(a: &[u8]) -> bool {
    let (v6, port) = (a.len() >= 24, [a[2], a[3], 0, 0]);
    if port == [0; 4] {
        return false;
    }
    let t = host_table(true, if v6 { 23 } else { 2 });
    // rows as in `listens`
    let (len, state, at, port_at, pid) = if v6 {
        (56, 48, 0..16, 20, 52)
    } else {
        (24, 0, 4..8, 8, 20)
    };
    let mine = if v6 { &a[8..24] } else { &a[4..8] };
    let zero = |ip: &[u8]| ip.iter().all(|&b| b == 0);
    let pids: Vec<u32> = (t.get(4..).unwrap_or_default().chunks_exact(len))
        .filter(|r| r[state] == 2 && r[port_at..port_at + 4] == port)
        .filter(|r| zero(mine) || zero(&r[at.clone()]))
        .map(|r| u32::from_le_bytes(r[pid..pid + 4].try_into().unwrap()))
        .collect();
    !pids.is_empty() && (crate::proctab::list().iter()).any(|i| pids.contains(&i.winpid))
}

/// Files of /proc/net that are not of netlink.rs.
pub fn net(name: &[u8]) -> Option<Vec<u8>> {
    let (tcp, v6) = match name {
        b"tcp" => (true, false),
        b"tcp6" => (true, true),
        b"udp" => (false, false),
        b"udp6" => (false, true),
        _ => return crate::procnet::file(name).map(String::into_bytes),
    };
    Some(table(tcp, v6, &mut crate::procnet::Inodes::default()).into_bytes())
}

/// /proc/net/{tcp,tcp6,udp,udp6} rows for sockets owned by this container's processes.
/// shortcut: queues/timers are 0.
pub(crate) fn table(tcp: bool, v6: bool, inodes: &mut crate::procnet::Inodes) -> String {
    let owners = crate::proctab::list();
    let t = host_table(tcp, if v6 { 23 } else { 2 });
    let u32at = |o: usize| u32::from_le_bytes(t[o..o + 4].try_into().unwrap());
    let port = |dw: u32| (dw as u16).swap_bytes();
    // Windows MIB_TCP_STATE (1..=12) -> Linux TCP_* state
    const ST: [u8; 13] = [7, 7, 0x0a, 2, 3, 1, 4, 5, 8, 0x0b, 9, 6, 7];
    let rowlen = match (tcp, v6) {
        (true, false) => 24,
        (true, true) => 56,
        (false, false) => 12,
        (false, true) => 28,
    };
    let mut s = if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    } else if tcp {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    } else {
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    }
    .to_string();
    if v6 && !tcp {
        s += " ref pointer drops";
    }
    s += "\n";
    let n = if t.len() >= 4 { u32at(0) as usize } else { 0 };
    let mut sl = 0;
    for k in 0..n {
        let o = 4 + k * rowlen;
        if o + rowlen > t.len() {
            break;
        }
        let own_peer = tcp
            && crate::bridge::net().is_some_and(|n| {
                let b = n.host_ip().octets();
                t[o + if v6 { 36 } else { 12 }..][..4] == b
            });
        // the row's addresses as the guest knows them (bridge.rs)
        let mut row = t[o..o + rowlen].to_vec();
        let mut published = false;
        let mut here = None; // the local end as Windows has it
        for (at, remote) in match (tcp, v6) {
            (true, false) => vec![(4, false), (12, true)],
            (true, true) => vec![(0, false), (24, true)],
            (false, _) => vec![(0, false)],
        } {
            let mut a = vec![if v6 { 23 } else { 2 }; 1];
            a.resize(if v6 { 8 } else { 4 }, 0);
            let len = if v6 { 16 } else { 4 };
            a.extend(&row[at..at + len]);
            let off = a.len() - len;
            // the port follows the address (after the scope id for IPv6)
            let pat = at + if v6 { 20 } else { 4 };
            a[2..4].copy_from_slice(&row[pat..pat + 2]);
            if !remote {
                here = crate::bridge::ip_of(&a).map(|ip| (ip, crate::bridge::port_of(&a)));
            }
            if !remote && tcp && crate::bridge::net().is_some() {
                // guests never hold a wildcard TCP listener here: that is the `-p` proxy
                published |= a[off..].iter().all(|&b| b == 0);
            }
            a = if remote && crate::bridge::ip_of(&a).is_some_and(|i| !i.is_unspecified()) {
                crate::bridge::peer(a, !tcp)
            } else if remote {
                a
            } else {
                crate::bridge::local(a, own_peer, !tcp)
            };
            row[pat..pat + 2].copy_from_slice(&a[2..4]);
            row[at..at + len].copy_from_slice(&a[off..off + len]);
        }
        if published {
            continue;
        }
        let raw = &t[o..o + rowlen];
        let t = &row[..];
        let o = 0;
        let u32at = |o: usize| u32::from_le_bytes(t[o..o + 4].try_into().unwrap());
        let addr6 = |o: usize| {
            (0..4)
                .map(|k| format!("{:08X}", u32at(o + 4 * k)))
                .collect::<String>()
        };
        // (local, local port, remote, remote port, state, pid)
        let (la, lp, ra, rp, st, pid) = match (tcp, v6) {
            (true, false) => (
                format!("{:08X}", u32at(o + 4)),
                u32at(o + 8),
                format!("{:08X}", u32at(o + 12)),
                u32at(o + 16),
                ST[(u32at(o) as usize).min(12)],
                u32at(o + 20),
            ),
            (true, true) => (
                addr6(o),
                u32at(o + 20),
                addr6(o + 24),
                u32at(o + 44),
                ST[(u32at(o + 48) as usize).min(12)],
                u32at(o + 52),
            ),
            (false, false) => (
                format!("{:08X}", u32at(o)),
                u32at(o + 4),
                "00000000".into(),
                0,
                7,
                u32at(o + 8),
            ),
            (false, true) => (addr6(o), u32at(o + 20), "0".repeat(32), 0, 7, u32at(o + 24)),
        };
        // Windows names the process that bound, which is gone once a daemon's parent has exited.
        // A listener or UDP socket at the address that is this container's alone, on a port that
        // one of its sockets holds registered, is ours all the same.
        // shortcut: not on the host's network, where no address tells whose a socket is
        let ours = |(ip, port)| {
            crate::bridge::net().is_some_and(|n| n.host_ip() == ip)
                && crate::ports::registered(!tcp, ip, port)
        };
        let (uid, ino) = match owners.iter().find(|i| i.winpid == pid && pid != 0) {
            Some(i) => (i.uid, inodes.of(i.pid, tcp, v6, raw)),
            None if (!tcp || st == 0x0a) && here.is_some_and(ours) => (owners.iter())
                .filter(|i| !i.zombie())
                .map(|i| (i.uid, inodes.of(i.pid, tcp, v6, raw)))
                .find(|&(_, ino)| ino != 0)
                .unwrap_or_default(),
            None => continue,
        };
        let (lp, rp) = (port(lp), port(rp));
        s += &if tcp {
            format!(
                "{sl:4}: {la}:{lp:04X} {ra}:{rp:04X} {st:02X} 00000000:00000000 00:00000000 00000000 {uid:5}        0 {ino} 1 0000000000000000 100 0 0 10 0\n"
            )
        } else {
            format!(
                "{sl:5}: {la}:{lp:04X} {ra}:{rp:04X} {st:02X} 00000000:00000000 00:00000000 00000000 {uid:5}        0 {ino} 2 0000000000000000 0\n"
            )
        };
        sl += 1;
    }
    s
}

fn reg_mhz() -> u32 {
    use windows_sys::Win32::System::Registry::*;
    let w = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (key, val) = (
        w("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"),
        w("~MHz"),
    );
    let (mut v, mut len) = (0u32, 4u32);
    // SAFETY: reads one REG_DWORD into a local of the given size.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            val.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut v as *mut u32).cast(),
            &mut len,
        )
    };
    if r == 0 { v } else { 0 }
}

/// XCR0 (which register states the OS saves); 0 without OSXSAVE.
pub(crate) fn xcr0(osxsave: bool) -> u64 {
    if !osxsave {
        return 0;
    }
    let (lo, hi): (u32, u32);
    // SAFETY: xgetbv(0) is valid when CPUID.1:ECX.OSXSAVE is set (checked above).
    unsafe { core::arch::asm!("xgetbv", in("ecx") 0, out("eax") lo, out("edx") hi) };
    (hi as u64) << 32 | lo as u64
}

/// Linux flag names for CPUID bits: (leaf, subleaf, register 0=eax..3=edx, names by bit).
type Flag = (u32, u32, u8, &'static [(u8, &'static str)]);
#[rustfmt::skip]
const FLAGS: &[Flag] = &[
    (1, 0, 3, &[(0, "fpu"), (1, "vme"), (2, "de"), (3, "pse"), (4, "tsc"), (5, "msr"), (6, "pae"), (7, "mce"), (8, "cx8"), (9, "apic"), (11, "sep"), (12, "mtrr"), (13, "pge"), (14, "mca"), (15, "cmov"), (16, "pat"), (17, "pse36"), (19, "clflush"), (21, "dts"), (22, "acpi"), (23, "mmx"), (24, "fxsr"), (25, "sse"), (26, "sse2"), (27, "ss"), (28, "ht"), (29, "tm"), (31, "pbe")]),
    (0x8000_0001, 0, 3, &[(11, "syscall"), (20, "nx"), (22, "mmxext"), (25, "fxsr_opt"), (26, "pdpe1gb"), (27, "rdtscp"), (29, "lm"), (30, "3dnowext"), (31, "3dnow")]),
    (1, 0, 2, &[(0, "pni"), (1, "pclmulqdq"), (2, "dtes64"), (3, "monitor"), (4, "ds_cpl"), (5, "vmx"), (6, "smx"), (7, "est"), (8, "tm2"), (9, "ssse3"), (11, "sdbg"), (12, "fma"), (13, "cx16"), (14, "xtpr"), (15, "pdcm"), (17, "pcid"), (18, "dca"), (19, "sse4_1"), (20, "sse4_2"), (21, "x2apic"), (22, "movbe"), (23, "popcnt"), (24, "tsc_deadline_timer"), (25, "aes"), (26, "xsave"), (28, "avx"), (29, "f16c"), (30, "rdrand"), (31, "hypervisor")]),
    (0x8000_0001, 0, 2, &[(0, "lahf_lm"), (1, "cmp_legacy"), (2, "svm"), (3, "extapic"), (4, "cr8_legacy"), (5, "abm"), (6, "sse4a"), (7, "misalignsse"), (8, "3dnowprefetch"), (9, "osvw"), (10, "ibs"), (11, "xop"), (12, "skinit"), (13, "wdt"), (15, "lwp"), (16, "fma4"), (17, "tce"), (21, "tbm"), (22, "topoext"), (23, "perfctr_core")]),
    (7, 0, 1, &[(0, "fsgsbase"), (1, "tsc_adjust"), (2, "sgx"), (3, "bmi1"), (4, "hle"), (5, "avx2"), (7, "smep"), (8, "bmi2"), (9, "erms"), (10, "invpcid"), (11, "rtm"), (14, "mpx"), (16, "avx512f"), (17, "avx512dq"), (18, "rdseed"), (19, "adx"), (20, "smap"), (21, "avx512ifma"), (23, "clflushopt"), (24, "clwb"), (25, "intel_pt"), (26, "avx512pf"), (27, "avx512er"), (28, "avx512cd"), (29, "sha_ni"), (30, "avx512bw"), (31, "avx512vl")]),
    (0xd, 1, 0, &[(0, "xsaveopt"), (1, "xsavec"), (2, "xgetbv1"), (3, "xsaves")]),
    (7, 0, 2, &[(1, "avx512vbmi"), (2, "umip"), (3, "pku"), (4, "ospke"), (5, "waitpkg"), (6, "avx512_vbmi2"), (8, "gfni"), (9, "vaes"), (10, "vpclmulqdq"), (11, "avx512_vnni"), (12, "avx512_bitalg"), (14, "avx512_vpopcntdq"), (22, "rdpid"), (27, "movdiri"), (28, "movdir64b")]),
    (7, 0, 3, &[(4, "fsrm"), (8, "avx512_vp2intersect"), (10, "md_clear"), (14, "serialize"), (29, "arch_capabilities")]),
];

fn cpuid(leaf: u32, sub: u32) -> [u32; 4] {
    let r = __cpuid_count(leaf, sub);
    [r.eax, r.ebx, r.ecx, r.edx]
}

/// Windows' records of cores and caches (of one processor group: 64 CPUs); empty on failure.
fn processors()
-> Vec<windows_sys::Win32::System::SystemInformation::SYSTEM_LOGICAL_PROCESSOR_INFORMATION> {
    use windows_sys::Win32::System::SystemInformation::*;
    let mut buf = vec![SYSTEM_LOGICAL_PROCESSOR_INFORMATION::default(); 256];
    let mut len = (buf.len() * size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>()) as u32;
    // SAFETY: fills up to `len` bytes of fixed-size records into our buffer.
    let ok = unsafe { GetLogicalProcessorInformation(buf.as_mut_ptr(), &mut len) } != 0;
    let n = if ok { len as usize } else { 0 };
    buf.truncate(n / size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>());
    buf
}

/// (cores, logical-CPU -> core index, last-level cache KiB) from the Windows topology.
fn topology(n: usize) -> (usize, Vec<usize>, u32) {
    use windows_sys::Win32::System::SystemInformation::*;
    let buf = processors();
    if buf.is_empty() {
        return (n, (0..n).collect(), 0);
    }
    let (mut cores, mut map, mut cache) = (0, vec![0; n], (0u8, 0u32));
    for r in &buf {
        if r.Relationship == RelationProcessorCore {
            for (cpu, m) in map.iter_mut().enumerate() {
                if r.ProcessorMask >> cpu & 1 != 0 {
                    *m = cores;
                }
            }
            cores += 1;
        } else if r.Relationship == RelationCache {
            // SAFETY: the Cache arm is the active one for RelationCache records.
            let c = unsafe { r.Anonymous.Cache };
            if c.Level > cache.0 {
                cache = (c.Level, c.Size / 1024);
            }
        }
    }
    (cores.max(1), map, cache.1)
}

/// /proc/cpuinfo from CPUID; AVX/AVX-512 flags only when the OS enabled their state.
pub fn cpuinfo() -> Vec<u8> {
    if engine_cpu::a64::active() {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        return (0..n)
            .map(|k| {
                format!(
                    "processor\t: {k}\nBogoMIPS\t: 2000.00\n\
                     Features\t: fp asimd aes pmull sha1 sha2 crc32 atomics cpuid asimddp\nCPU implementer\t: 0x41\n\
                     CPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd03\n\
                     CPU revision\t: 4\n\n"
                )
            })
            .collect::<String>()
            .into_bytes();
    }
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    let l0 = __cpuid(0);
    let vendor: Vec<u8> = [l0.ebx, l0.edx, l0.ecx]
        .iter()
        .flat_map(|r| r.to_le_bytes())
        .collect();
    let l1 = __cpuid(1);
    let (base_fam, base_model) = ((l1.eax >> 8) & 0xf, (l1.eax >> 4) & 0xf);
    let family = base_fam
        + if base_fam == 0xf {
            (l1.eax >> 20) & 0xff
        } else {
            0
        };
    let model = base_model
        + if base_fam == 6 || base_fam == 0xf {
            ((l1.eax >> 16) & 0xf) << 4
        } else {
            0
        };
    let ext_max = __cpuid(0x8000_0000).eax;
    let brand: String = if ext_max >= 0x8000_0004 {
        let b: Vec<u8> = (0x8000_0002..=0x8000_0004u32)
            .flat_map(|l| cpuid(l, 0))
            .flat_map(|r| r.to_le_bytes())
            .collect();
        String::from_utf8_lossy(&b)
            .trim_matches(['\0', ' '])
            .to_string()
    } else {
        "unknown".into()
    };
    let (phys, virt) = if ext_max >= 0x8000_0008 {
        let a = __cpuid(0x8000_0008).eax;
        (a & 0xff, (a >> 8) & 0xff)
    } else {
        (36, 48)
    };
    let x = xcr0(l1.ecx >> 27 & 1 != 0);
    let (avx_ok, avx512_ok) = (x & 6 == 6, x & 0xe6 == 0xe6);
    let avx: &[&str] = &["avx", "fma", "f16c", "avx2", "vaes", "vpclmulqdq"];
    let mut flags = Vec::new();
    for &(leaf, sub, reg, names) in FLAGS {
        let max = if leaf >= 0x8000_0000 { ext_max } else { l0.eax };
        if leaf > max {
            continue;
        }
        let v = cpuid(leaf, sub)[reg as usize];
        for &(bit, name) in names {
            let usable = if name.starts_with("avx512") {
                avx512_ok
            } else if avx.contains(&name) {
                avx_ok
            } else {
                true
            };
            if v >> bit & 1 != 0 && usable {
                flags.push(name);
            }
        }
    }
    let flags = flags.join(" ");
    let mhz = reg_mhz();
    let (cores, core_of, cache) = topology(n);
    let mut s = String::new();
    for (i, core) in core_of.iter().enumerate() {
        s += &format!(
            "processor\t: {i}\nvendor_id\t: {}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {brand}\n\
             stepping\t: {}\nmicrocode\t: 0xffffffff\ncpu MHz\t\t: {mhz}.000\ncache size\t: {cache} KB\n\
             physical id\t: 0\nsiblings\t: {n}\ncore id\t\t: {}\ncpu cores\t: {cores}\napicid\t\t: {i}\n\
             initial apicid\t: {i}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: {}\nwp\t\t: yes\n\
             flags\t\t: {flags}\nbugs\t\t:\nbogomips\t: {}.00\nclflush size\t: 64\ncache_alignment\t: 64\n\
             address sizes\t: {phys} bits physical, {virt} bits virtual\npower management:\n\n",
            String::from_utf8_lossy(&vendor),
            l1.eax & 0xf,
            core,
            l0.eax,
            mhz * 2,
        );
    }
    s.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_lists_and_masks() {
        assert_eq!(cpu_list(&[0, 1, 2, 5, 7, 8]), "0-2,5,7-8\n");
        assert_eq!(cpu_mask(&[0, 3], 6), "09\n");
        assert_eq!(cpu_mask(&[0, 33], 40), "00000002,00000001\n");
    }

    #[test]
    fn cpuinfo_and_stat_look_like_linux() {
        let c = String::from_utf8(cpuinfo()).unwrap();
        let n = std::thread::available_parallelism().unwrap().get();
        assert_eq!(c.matches("processor\t: ").count(), n);
        assert!(c.contains(" sse2 ") && c.contains(" lm "), "{c}");
        let s = String::from_utf8(stat()).unwrap();
        assert!(s.starts_with("cpu  "));
        let btime: i64 = s
            .lines()
            .find_map(|l| l.strip_prefix("btime "))
            .unwrap()
            .parse()
            .unwrap();
        assert!((btime - (now_secs() - uptime_secs() as i64)).abs() <= 1);
        let user: u64 = s.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(user > 0);
    }

    /// The files of the kernel that images open on Linux are there (scylla ends without
    /// fs/aio-nr). Lines with a `-` are of what we know to be missing.
    #[test]
    fn what_images_open() {
        let list = include_str!("../../../../tests/kernel-files.txt");
        let lines = list.lines().filter(|l| !l.starts_with(['#', '-']));
        let gone: Vec<&str> = lines
            .filter(|path| {
                let names: Vec<&[u8]> = path.split('/').skip(1).map(str::as_bytes).collect();
                match names[..] {
                    [b"proc", b"sys", ref r @ ..] => sys(r, b"h").is_none(),
                    [b"sys", ref r @ ..] => sysfs(r).is_none(),
                    [b"proc", b"zoneinfo"] => false,
                    [b"proc", name] => fixed(name).is_none(),
                    _ => true,
                }
            })
            .collect();
        assert!(gone.is_empty(), "missing: {gone:#?}");
    }

    #[test]
    fn a_cache_directory_is_filled_like_linux() {
        let cache = |kind, size, ways, cpus: &[usize]| Cache {
            level: if kind == (2, "Unified") { 2 } else { 1 },
            kind,
            size,
            line: 64,
            ways,
            cpus: cpus.to_vec(),
        };
        let all = [
            cache((0, "Data"), 48 << 10, 12, &[0]),
            cache((0, "Data"), 48 << 10, 12, &[1]),
            cache((2, "Unified"), 2 << 20, 16, &[1]),
        ];
        let mut got = std::collections::BTreeMap::new();
        cache_files(&all, 1, 2, "c", &mut |k, v| {
            got.insert(k, v.to_string());
        });
        let is = |k: &str, v: &str| assert_eq!(got[k], format!("{v}\n"), "{k}");
        is("c/index0/id", "1");
        is("c/index0/type", "Data");
        is("c/index0/size", "48K");
        is("c/index0/number_of_sets", "64");
        is("c/index0/shared_cpu_map", "2");
        is("c/index1/level", "2");
        is("c/index1/id", "0");
        is("c/index1/number_of_sets", "2048");
    }

    #[test]
    fn cpus_and_their_node_are_linked() {
        let f = |p: &str| sysfs(&p.split('/').map(str::as_bytes).collect::<Vec<_>>());
        let to = |p: &str| match f(p) {
            Some(VNode::Symlink(t)) => String::from_utf8(t).unwrap(),
            _ => panic!("{p}"),
        };
        assert_eq!(to("devices/system/cpu/cpu0/node0"), "../../node/node0");
        assert_eq!(to("devices/system/node/node0/cpu0"), "../../cpu/cpu0");
        for (dir, name) in [("cpu/cpu0", "node0"), ("node/node0", "cpu0")] {
            let Some(VNode::Dir(l)) = f(&format!("devices/system/{dir}")) else {
                panic!("{dir}")
            };
            assert!(l.contains(&(name.into(), 10)), "{dir}");
        }
    }

    #[test]
    fn sysctl_tree() {
        let h = b"abc";
        let f = |p: &str| sys(&p.split('/').map(str::as_bytes).collect::<Vec<_>>(), h);
        assert!(matches!(f("kernel/hostname"), Some(VNode::File(v)) if v == b"abc\n"));
        assert!(matches!(f("net/core/somaxconn"), Some(VNode::File(v)) if v == b"4096\n"));
        let Some(VNode::Dir(d)) = sys(&[], h) else {
            panic!()
        };
        let names: Vec<_> = d.iter().map(|(n, _)| n.as_slice()).collect();
        assert_eq!(names, [&b"kernel"[..], b"user", b"vm", b"fs", b"net"]);
        assert!(matches!(f("kernel/random"), Some(VNode::Dir(_))));
        assert!(f("kernel/nope").is_none());
        let Some(VNode::File(u)) = f("kernel/random/uuid") else {
            panic!()
        };
        assert_eq!(u.len(), 37);
        assert_eq!(u[14], b'4');
    }

    #[test]
    fn net_tables_have_headers() {
        for t in ["tcp", "tcp6", "udp", "udp6", "unix"] {
            let v = net(t.as_bytes()).unwrap();
            assert!(v.starts_with(b" ") || v.starts_with(b"Num"), "{t}");
            assert!(v.ends_with(b"\n"));
        }
    }
}
