//! The one place where a handle of another process is opened by its id (D159).
//!
//! The ids come from tables that processes share, and Windows gives an id to somebody else
//! as soon as its process is gone. So whoever wants to do more than look or wait gets only a
//! process that runs this program, and nobody gets the right to read or write the memory of
//! another process: the engine does not need it, and it is what programs that steal
//! passwords from memory ask for. The debugger in faults.rs has no such right either (D161).
use crate::sandbox::Owned;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use windows_sys::Win32::Foundation::{HANDLE, STILL_ACTIVE};
use windows_sys::Win32::System::Threading::*;

/// To ask for times, counters, the exit code; harmless with any process.
pub const LOOK: u32 = PROCESS_QUERY_LIMITED_INFORMATION;
/// To wait for the end.
pub const WAIT: u32 = PROCESS_SYNCHRONIZE;
pub const END: u32 = PROCESS_TERMINATE;
/// To copy handles from it and to it.
pub const HANDLES: u32 = PROCESS_DUP_HANDLE;
/// To hear of its faults, and what kind of memory it has where (faults.rs).
pub const DEBUG: u32 = PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION;

/// Our programs: they work with each other.
const OURS: [&str; 4] = [
    "winlinux.exe",
    "winlinux-dockerd.exe",
    "winlinux-snapshotter.exe",
    "containerd-shim-winlinux-v1.exe",
];

/// A handle of process `pid` for `access`, which are constants of this module. None: it has
/// ended, may not be opened, or (for all but `LOOK` and `WAIT`) is a program that is not ours.
pub fn open(pid: u32, access: u32) -> Option<Owned> {
    assert_eq!(
        access & !(LOOK | WAIT | END | HANDLES | DEBUG),
        0,
        "peer: access"
    );
    if access & !(LOOK | WAIT) == 0 {
        return by_id(pid, access);
    }
    // while this handle is open the id cannot be given to another process
    let look = by_id(pid, LOOK)?;
    // (Windows does not always know the program of a process that has ended)
    if !is_ours(&look) && !ended(&look) {
        return None;
    }
    by_id(pid, access)
}

fn ended(process: &Owned) -> bool {
    let mut code = 0;
    // SAFETY: a live handle and a local.
    unsafe { GetExitCodeProcess(process.0, &mut code) != 0 && code != STILL_ACTIVE as u32 }
}

/// Does this process run one of our programs?
pub fn is_ours(process: &Owned) -> bool {
    // SAFETY: the pseudo handle of this process.
    let me = image(unsafe { GetCurrentProcess() });
    let Some(it) = image(process.0) else {
        return false;
    };
    let name = Path::new(&it).file_name().map(|n| n.to_ascii_lowercase());
    // (the first for tests, which run the engine in a program of their own)
    me.as_ref() == Some(&it) || name.is_some_and(|n| OURS.iter().any(|o| n == **o))
}

fn by_id(pid: u32, access: u32) -> Option<Owned> {
    if pid == 0 {
        return None;
    }
    // SAFETY: plain call; the handle is owned.
    let h = unsafe { OpenProcess(access, 0, pid) };
    (!h.is_null()).then_some(Owned(h))
}

fn image(process: HANDLE) -> Option<OsString> {
    let mut b = [0u16; 1024];
    let mut n = b.len() as u32;
    // SAFETY: the buffer has the size given. The native name needs no drive letters, which
    // the sandbox cannot look up.
    let ok =
        unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_NATIVE, b.as_mut_ptr(), &mut n) };
    (ok != 0).then(|| OsString::from_wide(&b[..n as usize]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_programs() {
        let me = std::process::id();
        assert!(open(me, LOOK | WAIT).is_some());
        assert!(open(me, END | HANDLES).is_some());
        assert!(open(0, LOOK).is_none());
        let mut other = std::process::Command::new("cmd")
            .args(["/c", "pause"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(open(other.id(), LOOK | WAIT).is_some());
        assert!(open(other.id(), END).is_none());
        assert!(open(other.id(), HANDLES).is_none());
        assert!(open(other.id(), DEBUG).is_none());
        drop(other.stdin.take()); // it ends
        other.wait().unwrap();
    }

    /// No code of ours opens processes elsewhere, or reads the memory of others. New code
    /// that needs it: ask the process itself (engine-syscalls, procask.rs).
    #[test]
    fn nobody_else_opens_processes() {
        fn walk(dir: &Path, f: &mut impl FnMut(&Path, &str)) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, f);
                } else if p.extension().is_some_and(|e| e == "rs") {
                    f(&p, &std::fs::read_to_string(&p).unwrap());
                }
            }
        }
        const WORDS: [&str; 9] = [
            "OpenProcess(",
            "PROCESS_VM_",
            "PROCESS_ALL_ACCESS",
            "ReadProcessMemory",
            "WriteProcessMemory",
            "DebugActiveProcess",
            "CreateRemoteThread",
            "MiniDump",
            "SeDebugPrivilege",
        ];
        // the test that the sandbox refuses all this; the debugger of our own processes, which
        // gets by without their memory
        let allowed = |file: &str, word: &str| match file {
            "peer.rs" | "supervise.rs" => true,
            "faults.rs" => word == "DebugActiveProcess",
            _ => false,
        };
        let mut found = Vec::new();
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        walk(crates, &mut |p, text| {
            let name = p.file_name().unwrap().to_str().unwrap();
            for (i, l) in text.lines().enumerate() {
                let code = l.split("//").next().unwrap();
                if WORDS.iter().any(|w| code.contains(w) && !allowed(name, w)) {
                    found.push(format!("{}:{}: {l}", p.display(), i + 1));
                }
            }
        });
        assert!(found.is_empty(), "{}", found.join("\n"));
    }
}
