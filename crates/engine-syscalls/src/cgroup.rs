//! Real values for the synthetic `/sys/fs/cgroup` files, read from the container's job
//! object (`QueryInformationJobObject(NULL)` = the job of the calling process, so every
//! forked child sees the same job with no snapshot changes).
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::System::JobObjects::*;

/// JobObjectMemoryUsageInformation (class 28); not exported by windows-sys.
const MEMORY_USAGE_CLASS: JOBOBJECTINFOCLASS = 28;

#[repr(C)]
#[derive(Default)]
struct MemoryUsage {
    job_memory: u64,
    peak: u64,
}

fn query<T: Default>(class: JOBOBJECTINFOCLASS) -> Option<T> {
    let mut v = T::default();
    // SAFETY: NULL job = caller's job; v is a correctly sized, writable out buffer.
    let ok = unsafe {
        QueryInformationJobObject(
            std::ptr::null_mut(),
            class,
            &mut v as *mut T as _,
            size_of::<T>() as u32,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(v)
}

fn ext() -> Option<JOBOBJECT_EXTENDED_LIMIT_INFORMATION> {
    query(JobObjectExtendedLimitInformation)
}

/// memory.max: the job memory limit in bytes, or `max`.
pub fn memory_max() -> String {
    match ext() {
        Some(e) if e.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 => {
            e.JobMemoryLimit.to_string()
        }
        _ => "max".into(),
    }
}

/// pids.max: the active-process limit, or `max`.
pub fn pids_max() -> String {
    match ext() {
        Some(e) if e.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0 => {
            e.BasicLimitInformation.ActiveProcessLimit.to_string()
        }
        _ => "max".into(),
    }
}

/// cpu.max: `<quota> 100000` from the hard-cap rate (1/10000 of all CPUs), or `max 100000`.
pub fn cpu_max() -> String {
    let r: Option<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION> =
        query(JobObjectCpuRateControlInformation);
    if let Some(r) = r
        && r.ControlFlags & JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP != 0
    {
        // SAFETY: CpuRate is the active union member when HARD_CAP is set.
        let rate = unsafe { r.Anonymous.CpuRate } as u64;
        let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
        // shortcut: rate has 1/10000-of-all-CPUs granularity, so round to 1000us to show the
        // quota the user asked for (exact for < 100 CPUs).
        let quota = (rate * ncpu * 10 + 500) / 1000 * 1000;
        return format!("{quota} 100000");
    }
    "max 100000".into()
}

/// (memory.current, memory.peak) = committed job memory; None if the process is in no job.
pub fn memory_usage() -> Option<(u64, u64)> {
    query::<MemoryUsage>(MEMORY_USAGE_CLASS).map(|m| (m.job_memory, m.peak))
}

/// pids.current = live processes in the job.
pub fn pids_current() -> Option<u32> {
    query::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(JobObjectBasicAccountingInformation)
        .map(|a| a.ActiveProcesses)
}

/// The file of a container's folder with one byte for each process of it that was killed for
/// lack of memory. The container can write it; readers only take its length.
pub const OOM_FILE: &str = "oom";

static OOM: OnceLock<PathBuf> = OnceLock::new();

/// Where this container counts its kills.
pub fn set_oom_file(path: PathBuf) {
    let _ = OOM.set(path);
}

/// This process is about to be killed for lack of memory: counted once.
pub fn count_oom() {
    static COUNTED: AtomicBool = AtomicBool::new(false);
    if let Some(p) = OOM.get()
        && !COUNTED.swap(true, Ordering::SeqCst)
    {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p);
        let _ = f.and_then(|mut f| f.write_all(b"k"));
    }
}

/// memory.events. Without a limit of its own a kill is the host's doing: not an `oom`.
pub fn memory_events() -> String {
    let kills = OOM
        .get()
        .and_then(|p| std::fs::metadata(p).ok())
        .map_or(0, |m| m.len());
    let own = if memory_max() == "max" { 0 } else { kills };
    format!("low 0\nhigh 0\nmax {own}\noom {own}\noom_kill {kills}\noom_group_kill 0\n")
}
