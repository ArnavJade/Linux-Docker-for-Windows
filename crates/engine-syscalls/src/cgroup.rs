//! Real values for the synthetic `/sys/fs/cgroup` files, read from the container's job
//! object (`QueryInformationJobObject(NULL)` = the job of the calling process, so every
//! forked child sees the same job with no snapshot changes).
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
