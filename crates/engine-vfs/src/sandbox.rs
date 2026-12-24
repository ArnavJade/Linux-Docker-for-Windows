//! The Windows side of container isolation (S4-02). Guest code is native code in a Windows
//! process, so what it can do to the host is what that process may do. `winlinux run` and
//! `exec` therefore stay outside as the *supervisor*, and every process that runs guest
//! code gets
//! * a restricted token: an access also needs a grant to one of a few SIDs that no user
//!   file grants anything to (the user's own SID is not among them), no privileges, low
//!   integrity;
//! * no window system calls and no right to create processes: the supervisor starts forked
//!   children (broker.rs), which also keeps software restriction policies in force;
//! * an environment without the user's variables.
//!
//! SIDs of our own: one of all containers (image store, patch plans: read; shared names),
//! one per container (its directory, processes and named objects), so containers cannot
//! open each other's processes, and two per volume (change, read), held by the containers
//! that mount it.
//!
//! `WINLINUX_NO_SANDBOX=1` turns all of it off, for debugging.
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::{OnceLock, PoisonError, RwLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Threading::*;

/// Set in sandboxed processes: the container id.
pub const ENV: &str = "WINLINUX_SANDBOX";
/// Set in sandboxed processes: the pid of the supervisor (what outsiders know the run by).
pub const ENV_SUPERVISOR: &str = "WINLINUX_SUPERVISOR";
/// Handle of the registry copy that stands in for HKLM (until `enter` has used it).
const ENV_HKLM: &str = "WINLINUX_HKLM";

/// All containers. S-1-9 is the authority for application-defined SIDs.
pub(crate) const ALL: &str = "S-1-9-2003791467-1";
/// TrustedInstaller: grants on the Windows files, on nothing of the user's. It is only a
/// restricting SID, so access stays capped by what the user may do (read and execute).
const WINDOWS_FILES: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const EVERYONE: &str = "S-1-1-0";

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// The container this process is confined to; None outside a sandbox.
pub fn cid() -> Option<&'static str> {
    static CID: OnceLock<Option<String>> = OnceLock::new();
    CID.get_or_init(|| std::env::var(ENV).ok()).as_deref()
}

pub fn active() -> bool {
    cid().is_some()
}

/// Should `run`/`exec` confine what they start?
pub fn wanted() -> bool {
    !active() && std::env::var_os("WINLINUX_NO_SANDBOX").is_none_or(|v| v != "1")
}

fn hashed_sid(kind: u32, name: &str) -> String {
    let h = crate::store::sha256_bytes(name.as_bytes());
    let w = |i: usize| u32::from_le_bytes(h[i..i + 4].try_into().unwrap());
    format!("S-1-9-2003791467-{kind}-{}-{}-{}", w(0), w(4), w(8))
}

fn container_sid(cid: &str) -> String {
    hashed_sid(2, cid)
}

/// The SID that may change the volume in `dir`, or only read it.
pub fn volume_sid(dir: &Path, ro: bool) -> io::Result<String> {
    let dir = std::fs::canonicalize(dir)?;
    let name = dir.to_string_lossy().to_lowercase();
    Ok(hashed_sid(if ro { 4 } else { 3 }, &name))
}

fn last(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("sandbox: {what}: {e}"))
}

fn check(ok: i32, what: &str) -> io::Result<()> {
    if ok == 0 { Err(last(what)) } else { Ok(()) }
}

/// A security descriptor from SDDL; never freed (a few per process).
pub(crate) fn descriptor(sddl: &str) -> io::Result<PSECURITY_DESCRIPTOR> {
    let mut sd = null_mut();
    // SAFETY: NUL-terminated input, valid out-pointer.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    check(ok, "descriptor").map(|()| sd)
}

/// Security attributes for new objects.
pub struct Attributes(SECURITY_ATTRIBUTES);
// SAFETY: points to an immutable, leaked descriptor.
unsafe impl Send for Attributes {}
// SAFETY: as above.
unsafe impl Sync for Attributes {}

impl Attributes {
    pub fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &self.0
    }
}

fn attributes(sid: Option<&str>) -> Attributes {
    let sid = sid.map(|s| format!("(A;;GA;;;{s})")).unwrap_or_default();
    // low integrity label: an object made outside must be writable from inside
    let user = user_sid();
    let sddl = format!("D:(A;;GA;;;{user})(A;;GA;;;SY){sid}S:(ML;;NW;;;LW)");
    Attributes(SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor(&sddl).expect("constant SDDL"),
        bInheritHandle: 0,
    })
}

/// For named objects that several containers (or the daemon and a container) use.
pub fn shared() -> *const SECURITY_ATTRIBUTES {
    static S: OnceLock<Attributes> = OnceLock::new();
    S.get_or_init(|| attributes(Some(ALL))).as_ptr()
}

/// For named pipes of this container: pipes ignore the token's default DACL.
pub fn private() -> *const SECURITY_ATTRIBUTES {
    static S: OnceLock<Attributes> = OnceLock::new();
    S.get_or_init(|| attributes(cid().map(container_sid).as_deref()))
        .as_ptr()
}

/// For named objects of the containers that have the volume in `dir`, and a name for it.
pub fn of_volume(dir: &Path) -> io::Result<(String, Attributes)> {
    let (rw, ro) = (volume_sid(dir, false)?, volume_sid(dir, true)?);
    let a = attributes(Some(&format!("{rw})(A;;GA;;;{ro}")));
    Ok((rw, a))
}

/// For the supervisor's objects that container `cid` uses.
pub fn of_container(cid: &str) -> Attributes {
    attributes(Some(&container_sid(cid)))
}

pub(crate) struct Sid(pub(crate) PSID);

impl Sid {
    pub(crate) fn parse(s: &str) -> io::Result<Sid> {
        let mut p = null_mut();
        // SAFETY: NUL-terminated input, valid out-pointer.
        check(
            unsafe { ConvertStringSidToSidW(wide(s).as_ptr(), &mut p) },
            s,
        )?;
        Ok(Sid(p))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(self.0) };
    }
}

/// An owned kernel handle.
pub struct Owned(pub HANDLE);

impl Owned {
    /// The handle, for whoever closes it.
    pub fn into_raw(self) -> HANDLE {
        std::mem::ManuallyDrop::new(self).0
    }
}

// SAFETY: a kernel handle is usable from any thread.
unsafe impl Send for Owned {}
// SAFETY: as above.
unsafe impl Sync for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// One variable-sized item of token information.
fn token_info(tok: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut n = 0;
    // SAFETY: size query, then a buffer of (at least) that size.
    unsafe {
        GetTokenInformation(tok, class, null_mut(), 0, &mut n);
        let mut b = vec![0u64; n as usize / 8 + 1];
        check(
            GetTokenInformation(tok, class, b.as_mut_ptr().cast(), n, &mut n),
            "token",
        )?;
        Ok(b)
    }
}

fn sid_string(sid: PSID) -> String {
    let mut s = null_mut();
    // SAFETY: a valid SID; the string is NUL-terminated and freed after copying.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return String::new();
        }
        let n = (0..).take_while(|&i| *s.add(i) != 0).count();
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s.cast());
        out
    }
}

/// The volume SIDs of the container whose job is `job`, for another process of the same
/// container. From the token of a running one: nothing inside can change that.
pub fn volumes_of(job: &Owned) -> io::Result<Vec<String>> {
    use windows_sys::Win32::System::JobObjects::*;
    let mut list = [0u64; 1 + 1024]; // two counts, then the pids
    let mut last_error = io::Error::other("sandbox: the container has no process");
    // SAFETY: the buffer's size is passed along (a longer list is cut); handles are owned;
    // token information is read as the structure of its class.
    unsafe {
        let size = size_of_val(&list) as u32;
        let p = list.as_mut_ptr().cast();
        QueryInformationJobObject(job.0, JobObjectBasicProcessIdList, p, size, null_mut());
        let n = (list[0] >> 32) as usize;
        for &pid in list[1..].iter().take(n) {
            let process = crate::peer::open(pid as u32, crate::peer::LOOK);
            let mut tok = null_mut();
            if process.is_none_or(|p| OpenProcessToken(p.0, TOKEN_QUERY, &mut tok) == 0) {
                last_error = last("container process");
                continue; // it has just ended
            }
            let sids = token_info(Owned(tok).0, TokenRestrictedSids)?;
            let sids = &*sids.as_ptr().cast::<TOKEN_GROUPS>();
            let sids = std::slice::from_raw_parts(sids.Groups.as_ptr(), sids.GroupCount as usize);
            let volume = |s: &String| {
                s.starts_with("S-1-9-2003791467-3-") || s.starts_with("S-1-9-2003791467-4-")
            };
            return Ok(sids
                .iter()
                .map(|s| sid_string(s.Sid))
                .filter(volume)
                .collect());
        }
    }
    Err(last_error)
}

/// The user's SID. (Not `OW`, owner rights: a restricted token does not get those.)
pub(crate) fn user_sid() -> &'static str {
    static SID: OnceLock<String> = OnceLock::new();
    SID.get_or_init(|| {
        let mut tok = null_mut();
        // SAFETY: our own token, whose information is read as the structure of its class.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok);
            let user = token_info(Owned(tok).0, TokenUser).expect("own token");
            sid_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid)
        }
    })
}

/// The token of container `cid`'s processes, and the descriptor for the processes.
/// `volumes`: the SIDs of its volumes.
fn token(cid: &str, volumes: &[String]) -> io::Result<(Owned, PSECURITY_DESCRIPTOR)> {
    let own = container_sid(cid);
    let mut tok = null_mut();
    // SAFETY: plain token calls; every pointer is to a live local or an owned SID.
    unsafe {
        check(
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                &mut tok,
            ),
            "own token",
        )?;
        let tok = Owned(tok);
        let sids = [WINDOWS_FILES, EVERYONE, ALL, &own]
            .into_iter()
            .chain(volumes.iter().map(|v| &**v))
            .map(Sid::parse)
            .collect::<io::Result<Vec<_>>>()?;
        let entry = |sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        };
        // not the logon session's: it opens the user's processes and named objects (named.rs)
        let list: Vec<_> = sids.iter().map(|s| entry(s.0)).collect();
        let admins = Sid::parse("S-1-5-32-544")?;
        let deny = [entry(admins.0)];
        let mut out = null_mut();
        check(
            CreateRestrictedToken(
                tok.0,
                DISABLE_MAX_PRIVILEGE,
                1,
                deny.as_ptr(),
                0,
                null(),
                list.len() as u32,
                list.as_ptr(),
                &mut out,
            ),
            "restricted token",
        )?;
        let out = Owned(out);
        // What the container's processes create belongs to it and to the user.
        let user = user_sid();
        let sd = descriptor(&format!("D:(A;;GA;;;{user})(A;;GA;;;SY)(A;;GA;;;{own})"))?;
        let (mut present, mut dflt, mut dacl) = (0, 0, null_mut());
        check(
            GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut dflt),
            "dacl",
        )?;
        let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        check(
            SetTokenInformation(
                out.0,
                TokenDefaultDacl,
                (&raw const dacl).cast(),
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            ),
            "default dacl",
        )?;
        let low = Sid::parse("S-1-16-4096")?;
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low.0,
                Attributes: 0x20, // SE_GROUP_INTEGRITY
            },
        };
        check(
            SetTokenInformation(
                out.0,
                TokenIntegrityLevel,
                (&raw const label).cast(),
                size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(low.0),
            ),
            "integrity level",
        )?;
        Ok((out, sd))
    }
}

/// Our own standard handles, made inheritable.
pub fn std_handles() -> [HANDLE; 3] {
    use windows_sys::Win32::System::Console::*;
    [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|n| {
        // SAFETY: our own standard handles.
        unsafe {
            let h = GetStdHandle(n);
            SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            h
        }
    })
}

/// Starts processes of one container.
pub struct Launcher {
    token: Owned,
    process_sd: usize,
    job: Owned,
    hklm: Owned,
    exe: Vec<u16>,
    /// The container has ended; locked for reading while a process is made.
    ended: RwLock<bool>,
}

/// A process of the container as its creator sees it.
pub struct Spawned {
    pub pid: u32,
    pub process: Owned,
}

impl Launcher {
    /// `job`: the container's job object; every process is born in it. `volumes`: what it
    /// may open besides its own directory (`volume_sid`).
    pub fn new(cid: &str, job: Owned, volumes: &[String]) -> io::Result<Launcher> {
        crate::named::directory()?; // the container cannot make it
        let (token, sd) = token(cid, volumes)?;
        Ok(Launcher {
            token,
            process_sd: sd as usize,
            job,
            hklm: registry_copy()?,
            exe: wide(std::env::current_exe()?),
            ended: Default::default(),
        })
    }

    /// Ends the processes of the container. A spare that was on its way must not come after:
    /// it would make the directory again that is deleted next.
    pub fn end(&self, code: u32) {
        let mut ended = self.ended.write().unwrap_or_else(PoisonError::into_inner);
        *ended = true;
        // SAFETY: a job handle we own.
        unsafe { windows_sys::Win32::System::JobObjects::TerminateJobObject(self.job.0, code) };
    }

    /// Is the container far from its limits for processes and memory? The spare processes
    /// count there, too.
    pub fn has_room(&self) -> bool {
        use windows_sys::Win32::System::JobObjects::*;
        const PROCESSES: u32 = 32;
        const MEMORY: u64 = 128 << 20;
        const MEMORY_USAGE: JOBOBJECTINFOCLASS = 28; // not in windows-sys
        // SAFETY: plain integers, which the calls fill in; a failure leaves zeros.
        unsafe {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            let mut active: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
            let mut memory = [0u64; 2]; // now, at most
            let ask = |class, p: *mut std::ffi::c_void, n: usize| {
                QueryInformationJobObject(self.job.0, class, p, n as u32, null_mut()) != 0
            };
            let (l, a, m) = (&raw mut limits, &raw mut active, &raw mut memory);
            if !ask(
                JobObjectExtendedLimitInformation,
                l.cast(),
                size_of_val(&*l),
            ) || !ask(
                JobObjectBasicAccountingInformation,
                a.cast(),
                size_of_val(&*a),
            ) || !ask(MEMORY_USAGE, m.cast(), size_of_val(&*m))
            {
                return false;
            }
            let basic = &limits.BasicLimitInformation;
            let set = |flag| basic.LimitFlags & flag != 0;
            (!set(JOB_OBJECT_LIMIT_ACTIVE_PROCESS)
                || active.ActiveProcesses + PROCESSES <= basic.ActiveProcessLimit)
                && (!set(JOB_OBJECT_LIMIT_JOB_MEMORY)
                    || memory[0] + MEMORY <= limits.JobMemoryLimit as u64)
        }
    }

    /// Is `process` one of the container's?
    pub fn owns(&self, process: &Owned) -> bool {
        let mut yes = 0;
        // SAFETY: valid handles and out-pointer.
        let ok = unsafe {
            windows_sys::Win32::System::JobObjects::IsProcessInJob(process.0, self.job.0, &mut yes)
        };
        ok != 0 && yes != 0
    }

    /// Runs winlinux.exe with `args`, the environment block `env`, the standard handles
    /// `std` and the further inherited handles `extra`. All handles must be inheritable;
    /// the child gets no others.
    pub fn spawn(
        &self,
        args: &str,
        env: &[u16],
        std: [HANDLE; 3],
        extra: &[HANDLE],
    ) -> io::Result<Spawned> {
        // no window system, no legacy injection points, no remote or low-label DLLs
        let mitigations: u64 = 1 << 28 | 1 << 32 | 1 << 52 | 1 << 56;
        let no_child_processes = 1u32;
        let mut handles: Vec<HANDLE> = Vec::new();
        for &h in std.iter().chain(extra).chain([&self.hklm.0]) {
            if !h.is_null() && h != INVALID_HANDLE_VALUE && !handles.contains(&h) {
                handles.push(h); // the list refuses duplicates
            }
        }
        let job = [self.job.0];
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.process_sd as _,
            bInheritHandle: 0,
        };
        let mut cmd = wide(format!("winlinux.exe {args}"));
        let env = [&wide(format!("{ENV_HKLM}={}", self.hklm.0 as usize)), env].concat();
        // SAFETY: the attribute list is sized by the first call and refers to locals that
        // outlive CreateProcessAsUserW; `env` ends with two NULs.
        unsafe {
            let mut size = 0;
            InitializeProcThreadAttributeList(null_mut(), 4, 0, &mut size);
            let mut buf = vec![0u64; size / 8 + 1];
            let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
            check(
                InitializeProcThreadAttributeList(list, 4, 0, &mut size),
                "attributes",
            )?;
            let set = |attr: u32, p: *const std::ffi::c_void, n: usize| {
                check(
                    UpdateProcThreadAttribute(list, 0, attr as usize, p, n, null_mut(), null_mut()),
                    "process attribute",
                )
            };
            set(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr().cast(),
                size_of_val(&handles[..]),
            )?;
            set(PROC_THREAD_ATTRIBUTE_JOB_LIST, job.as_ptr().cast(), 8)?;
            set(
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                (&raw const mitigations).cast(),
                8,
            )?;
            set(
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (&raw const no_child_processes).cast(),
                4,
            )?;
            let mut si: STARTUPINFOEXW = std::mem::zeroed();
            si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            [
                si.StartupInfo.hStdInput,
                si.StartupInfo.hStdOutput,
                si.StartupInfo.hStdError,
            ] = std;
            si.lpAttributeList = list;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ended = self.ended.read().unwrap_or_else(PoisonError::into_inner);
            if *ended {
                DeleteProcThreadAttributeList(list);
                return Err(io::Error::other("the container has ended"));
            }
            let ok = CreateProcessAsUserW(
                self.token.0,
                self.exe.as_ptr(),
                cmd.as_mut_ptr(),
                &sa,
                &sa,
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr().cast(),
                null(),
                &si.StartupInfo,
                &mut pi,
            );
            let r = check(ok, "create process");
            drop(ended);
            DeleteProcThreadAttributeList(list);
            r?;
            CloseHandle(pi.hThread);
            Ok(Spawned {
                pid: pi.dwProcessId,
                process: Owned(pi.hProcess),
            })
        }
    }
}

/// Environment block for the first process of a container: ours without the user's
/// variables, except those named in `keep` (`-e NAME` takes the host's value).
pub fn environment(cid: &str, keep: &[&str]) -> Vec<u16> {
    const SYSTEM: [&str; 9] = [
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "PATH",
        "LOCALAPPDATA", // where the store is
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "OS",
        "RUST_BACKTRACE",
    ];
    let mut vars: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| {
            let u = k.to_ascii_uppercase();
            u.starts_with("WINLINUX_")
                || SYSTEM.contains(&&*u)
                || keep.iter().any(|n| n.eq_ignore_ascii_case(k))
        })
        .collect();
    vars.extend([
        (ENV.into(), cid.into()),
        (ENV_SUPERVISOR.into(), std::process::id().to_string()),
    ]);
    let mut b: Vec<u16> = vars
        .iter()
        .flat_map(|(k, v)| wide(format!("{k}={v}")))
        .collect();
    b.push(0);
    b
}

/// The current environment block (what a forked child must get), without `ENV_SUPERVISOR`:
/// that is another one for `docker exec`.
pub fn current_environment() -> Vec<u16> {
    let mut b: Vec<u16> = std::env::vars_os()
        .filter(|(k, _)| k != ENV_SUPERVISOR)
        .flat_map(|(mut k, v)| {
            k.push("=");
            k.push(v);
            wide(k)
        })
        .collect();
    b.push(0);
    b
}

/// First thing in a sandboxed process: registry reads of HKEY_LOCAL_MACHINE go to the
/// copy made by `registry_copy` (Winsock cannot start without its catalog).
pub fn enter() -> Result<(), String> {
    let k = std::env::var(ENV_HKLM).ok().and_then(|k| k.parse().ok());
    let k: usize = k.ok_or("sandbox: no registry copy")?;
    // SAFETY: a key handle inherited for this; the environment is only touched here,
    // before any other thread runs.
    let e = unsafe {
        std::env::remove_var(ENV_HKLM);
        RegOverridePredefKey(HKEY_LOCAL_MACHINE, k as HKEY)
    };
    if e != 0 {
        return Err(format!("sandbox: registry copy: error {e}"));
    }
    Ok(())
}

/// The keys of HKEY_LOCAL_MACHINE that Winsock and we read. Their ACLs grant only
/// `Users`, which would open every world-readable file as well.
const HKLM_KEYS: [&str; 12] = [
    r"SYSTEM\CurrentControlSet\Services\WinSock2\Parameters",
    r"SYSTEM\CurrentControlSet\Services\Winsock",
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
    r"SYSTEM\CurrentControlSet\Services\Psched\Parameters",
    r"SYSTEM\CurrentControlSet\Services\afunix\Parameters",
    r"SYSTEM\CurrentControlSet\Services\vmbus\Parameters",
    r"SYSTEM\CurrentControlSet\Services\RFCOMM\Parameters",
    r"SYSTEM\CurrentControlSet\Services\AFD\Parameters",
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
    r"SYSTEM\CurrentControlSet\Control\ServiceProvider",
    r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
];

/// Copies `HKLM_KEYS` to a volatile key of the user that containers may read; made once
/// per logon and Winsock configuration. Returns an inheritable read-only handle, as
/// containers cannot open anything of the user's registry by name.
fn registry_copy() -> io::Result<Owned> {
    let err = |e: u32, what: &str| match e {
        0 => Ok(()),
        e => {
            let e = io::Error::from_raw_os_error(e as i32);
            Err(io::Error::new(e.kind(), format!("sandbox: {what}: {e}")))
        }
    };
    let sd = descriptor(&format!(
        "D:P(A;OICI;KA;;;{})(A;OICI;KA;;;SY)(A;OICI;KR;;;{ALL})",
        user_sid()
    ))?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: registry calls on keys opened here, with NUL-terminated names and buffers
    // whose sizes are passed along.
    unsafe {
        let create = |path: &str| -> io::Result<HKEY> {
            let mut k = null_mut();
            let e = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(path).as_ptr(),
                0,
                null(),
                REG_OPTION_VOLATILE,
                KEY_ALL_ACCESS,
                &sa,
                &mut k,
                null_mut(),
            );
            err(e, path).map(|()| k)
        };
        let open = |k: &str| {
            let mut h = null_mut();
            (RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(k).as_ptr(), 0, KEY_READ, &mut h) == 0)
                .then_some(h)
        };
        // the catalogs count their changes: a new VPN client gets a new copy
        let mut serial = 0u64;
        for c in ["Protocol_Catalog9", "NameSpace_Catalog5"] {
            let (mut v, mut n) = (0u32, 4u32);
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(format!("{}\\{c}", HKLM_KEYS[0])).as_ptr(),
                wide("Serial_Access_Num").as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&raw mut v).cast(),
                &mut n,
            );
            serial = serial << 32 | v as u64;
        }
        let base = format!("Software\\winlinux-hklm-2-{serial:x}");
        const DONE: &str = "complete";
        let done = |k: HKEY| {
            let name = wide(DONE);
            RegQueryValueExW(k, name.as_ptr(), null(), null_mut(), null_mut(), null_mut()) == 0
        };
        let root = create(&base)?;
        if !done(root) {
            for k in HKLM_KEYS {
                if let Some(src) = open(k) {
                    let dst = create(&format!("{base}\\{k}"))?;
                    copy_key(src, dst, &sa);
                    RegCloseKey(src);
                    RegCloseKey(dst);
                }
            }
            RegSetValueExW(
                root,
                wide(DONE).as_ptr(),
                0,
                REG_DWORD,
                [1u8, 0, 0, 0].as_ptr(),
                4,
            );
        }
        RegCloseKey(root);
        let mut k = null_mut();
        let e = RegOpenKeyExW(HKEY_CURRENT_USER, wide(&base).as_ptr(), 0, KEY_READ, &mut k);
        err(e, &base)?;
        check(
            SetHandleInformation(k, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
            "registry copy",
        )?;
        Ok(Owned(k))
    }
}

/// Copies values and subkeys; what the user may not read is left out. (RegCopyTree would
/// copy the ACLs too.)
///
/// # Safety
/// `src` and `dst` are open registry keys, `sa` a valid descriptor for keys.
unsafe fn copy_key(src: HKEY, dst: HKEY, sa: &SECURITY_ATTRIBUTES) {
    let mut name = vec![0u16; 16384]; // the longest value name
    let mut data = vec![0u8; 1 << 16];
    // SAFETY: buffer sizes are passed along; the keys are open per the contract.
    unsafe {
        for i in 0.. {
            let (mut n, mut ty, mut len) = (name.len() as u32, 0, data.len() as u32);
            let (p, d) = (name.as_mut_ptr(), data.as_mut_ptr());
            match RegEnumValueW(src, i, p, &mut n, null(), &mut ty, d, &mut len) {
                0 => RegSetValueExW(dst, p, 0, ty, d, len),
                ERROR_MORE_DATA => continue,
                _ => break,
            };
        }
        for i in 0.. {
            let mut n = name.len() as u32;
            let p = name.as_mut_ptr();
            let none = null_mut();
            if RegEnumKeyExW(src, i, p, &mut n, null(), none, null_mut(), null_mut()) != 0 {
                break;
            }
            let (mut a, mut b) = (null_mut(), null_mut());
            if RegOpenKeyExW(src, p, 0, KEY_READ, &mut a) != 0 {
                continue;
            }
            let opt = REG_OPTION_VOLATILE;
            if RegCreateKeyExW(
                dst,
                p,
                0,
                null(),
                opt,
                KEY_ALL_ACCESS,
                sa,
                &mut b,
                null_mut(),
            ) == 0
            {
                copy_key(a, b, sa);
                RegCloseKey(b);
            }
            RegCloseKey(a);
        }
    }
}

/// Lets containers read the image store and the patch plans; once per store.
pub fn prepare_store(store: &crate::Store) -> io::Result<()> {
    let marker = store.root.join("sandbox-acl-1");
    // Until version 2 every container could write plans, for all others to run.
    let plans = store.root.join("sandbox-acl-2");
    if plans.exists() {
        return Ok(());
    }
    let gate = crate::gate::Gate::for_db(&store.root)?;
    let _g = gate.enter()?;
    if !marker.exists() {
        if std::fs::read_dir(store.root.join("blobs/sha256"))?
            .next()
            .is_some()
        {
            eprintln!("winlinux: preparing the image store for sandboxed containers (once)...");
        }
        // tmp: files are written there and renamed into the others, ACL included
        for d in ["tmp", "images", "layers", "blobs"] {
            grant(&store.root.join(d), To::AllRead, true)?;
        }
        std::fs::write(marker, "")?;
    }
    if !plans.exists() {
        let dir = store.root.join("plans");
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        std::fs::create_dir_all(&dir)?;
        grant(&dir, To::AllRead, true)?;
        std::fs::write(plans, "")?;
    }
    Ok(())
}

/// Opens `rel` in `dir` for the outside (dockerd, the supervisor), where `dir` is ours but
/// what is in it may come from a hostile container: a link there, which would be followed
/// with the user's rights, is an error. Inside the sandbox this is a plain open.
/// `through`: writes reach the disk before they return.
pub fn open_in(
    dir: &Path,
    rel: &Path,
    options: &std::fs::OpenOptions,
    through: bool,
) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, GetFinalPathNameByHandleW,
    };
    let path = dir.join(rel);
    let mut o = options.clone();
    let through = if through { FILE_FLAG_WRITE_THROUGH } else { 0 };
    if active() {
        return o.custom_flags(through).open(path);
    }
    let flags = through | FILE_FLAG_OPEN_REPARSE_POINT;
    let f = o.custom_flags(flags).open(&path)?;
    let mut real = vec![0u16; 1 << 15];
    // SAFETY: an open file; the buffer's length is passed along.
    let n = unsafe {
        let len = real.len() as u32;
        GetFinalPathNameByHandleW(f.as_raw_handle() as _, real.as_mut_ptr(), len, 0)
    };
    let real = String::from_utf16_lossy(&real[..(n as usize).min(real.len())]);
    // checked after opening, on the open file: nobody can swap it any more
    let want = std::fs::canonicalize(dir)?.join(rel);
    if !f.metadata()?.is_file() || real.to_lowercase() != want.to_string_lossy().to_lowercase() {
        let e = format!("{} leads to {real}: refused", path.display());
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, e));
    }
    Ok(f)
}

/// Who `grant` admits to a directory tree.
pub enum To<'a> {
    /// Every container may read.
    AllRead,
    /// The containers that mount this volume may read or change it.
    Volume,
    /// One container may change.
    One(&'a str),
}

/// Adds an inheritable grant to `dir` and everything in it, unless `dir` has one already
/// (`force`: even then; an earlier call may have been interrupted in a large tree).
pub fn grant(dir: &Path, to: To, force: bool) -> io::Result<()> {
    let volume = matches!(to, To::Volume);
    let (sid, write) = match to {
        To::AllRead => (ALL.to_string(), false),
        To::Volume => (volume_sid(dir, false)?, true),
        To::One(cid) => (container_sid(cid), true),
    };
    let path = wide(dir);
    let sid = Sid::parse(&sid)?;
    let err = |e: u32| {
        let e = io::Error::from_raw_os_error(e as i32);
        io::Error::new(e.kind(), format!("sandbox: {}: {e}", dir.display()))
    };
    // SAFETY: NUL-terminated path; ACLs come from the system calls and are freed after use.
    unsafe {
        let (mut old, mut sd) = (null_mut(), null_mut());
        let e = GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old,
            null_mut(),
            &mut sd,
        );
        if e != 0 {
            return Err(err(e));
        }
        let mut have = false;
        for i in 0..if old.is_null() { 0 } else { (*old).AceCount } {
            let mut ace = null_mut();
            if GetAce(old, i as u32, &mut ace) != 0 {
                let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
                have |= (*ace).Header.AceType == 0 // ACCESS_ALLOWED_ACE_TYPE
                    && EqualSid((&raw mut (*ace).SidStart).cast(), sid.0) != 0;
            }
        }
        if have && !force {
            LocalFree(sd);
            return Ok(());
        }
        // FILE_ALL_ACCESS without WRITE_DAC and WRITE_OWNER, or read + execute
        const WRITE: u32 = 0x0013_01FF;
        const READ: u32 = 0x0012_00A9;
        let entry = |sid: &Sid, access, mode| {
            let mut ea: EXPLICIT_ACCESS_W = std::mem::zeroed();
            ea.grfAccessPermissions = access;
            ea.grfAccessMode = mode;
            ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
            ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            ea.Trustee.ptstrName = sid.0.cast();
            ea
        };
        let mut ea = vec![entry(&sid, if write { WRITE } else { READ }, GRANT_ACCESS)];
        let others = (Sid::parse(ALL)?, Sid::parse(&volume_sid(dir, true)?)?);
        if volume {
            // before volumes had their own SIDs, they were open to all containers
            ea.push(entry(&others.0, 0, REVOKE_ACCESS));
            ea.push(entry(&others.1, READ, GRANT_ACCESS));
        }
        let mut new = null_mut();
        let mut e = SetEntriesInAclW(ea.len() as u32, ea.as_ptr(), old, &mut new);
        if e == 0 {
            let mut info = DACL_SECURITY_INFORMATION;
            let mut sacl = null_mut();
            if write {
                let low = descriptor("S:(ML;OICI;NW;;;LW)")?;
                let (mut p, mut d) = (0, 0);
                GetSecurityDescriptorSacl(low, &mut p, &mut sacl, &mut d);
                info |= LABEL_SECURITY_INFORMATION;
            }
            let none = null_mut();
            e = SetNamedSecurityInfoW(path.as_ptr(), SE_FILE_OBJECT, info, none, none, new, sacl);
            LocalFree(new.cast());
        }
        LocalFree(sd);
        if e != 0 { Err(err(e)) } else { Ok(()) }
    }
}
