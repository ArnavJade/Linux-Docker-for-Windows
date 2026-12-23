//! SysV shared memory (shmget/shmat/shmdt/shmctl), needed by postgres.
//! Segment table: named section `Local\winlinux-sysvshm-<container>` of 128
//! slots (slot 0 = header with the id generation counter). Each segment's pages:
//! named pagefile section `Local\winlinux-sysv-<container>-<id>`; shmat maps a
//! fresh handle to it with `GuestMemory::map_shared`, so fork shares it (D24).
//! The container's init holds a handle to each segment until IPC_RMID.
//! shortcuts: shm_nattch counts shmat/shmdt calls (not fork inheritance or exit);
//! IPC_RMID frees the id at once (attached mappings stay valid); shmat ignores a
//! requested address.
use crate::guest::write_val;
use crate::{Process, R};
use engine_abi::errno::*;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;

const SLOTS: usize = 128;
const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const SHM_RDONLY: u64 = 0o10000;

#[repr(C)]
struct Seg {
    /// shmid, 0 = free slot (slot 0: id generation counter).
    id: AtomicI32,
    key: AtomicI32,
    size: AtomicU64,
    mode: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
    cuid: AtomicU32,
    cgid: AtomicU32,
    cpid: AtomicU32,
    lpid: AtomicU32,
    nattch: AtomicU32,
    atime: AtomicU64,
    dtime: AtomicU64,
    ctime: AtomicU64,
    /// The handle in init that keeps it alive.
    kept: AtomicU64,
}

struct Table {
    segs: &'static [Seg],
    host: String,
}

static TABLE: OnceLock<Option<Table>> = OnceLock::new();
/// This process's attachments: guest address -> (shmid, bytes).
static ATTACHED: Mutex<Vec<(u64, i32, u64)>> = Mutex::new(Vec::new());
/// The handles of segments that init itself made (for others see `sysvipc::keep`).
static CREATED: Mutex<Vec<(i32, usize)>> = Mutex::new(Vec::new());

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn table(p: &Process) -> R<&'static Table> {
    TABLE
        .get_or_init(|| {
            let host = String::from_utf8_lossy(&p.hostname).into_owned();
            let size = SLOTS * size_of::<Seg>();
            let name = wide(&format!("Local\\winlinux-sysvshm-{host}"));
            // SAFETY: pagefile section mapped for the process lifetime; all fields atomic.
            unsafe {
                let h = CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    size as u32,
                    name.as_ptr(),
                );
                let new = GetLastError() != ERROR_ALREADY_EXISTS;
                if h.is_null() {
                    return None;
                }
                if new {
                    crate::sysvipc::keep(h);
                }
                let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, size);
                if v.Value.is_null() {
                    return None;
                }
                Some(Table {
                    segs: std::slice::from_raw_parts(v.Value as *const Seg, SLOTS),
                    host,
                })
            }
        })
        .as_ref()
        .ok_or(ENOMEM)
}

fn now() -> u64 {
    crate::vfs::now_secs() as u64
}

impl Table {
    fn seg_name(&self, id: i32) -> Vec<u16> {
        wide(&format!("Local\\winlinux-sysv-{}-{id}", self.host))
    }

    fn by_id(&self, id: i32) -> R<&Seg> {
        let idx = (id & 0x7f) as usize;
        match self.segs.get(idx) {
            Some(s) if idx != 0 && id > 0 && s.id.load(SeqCst) == id => Ok(s),
            _ => Err(EINVAL),
        }
    }
}

/// shmget(key, size, flags)
pub fn shmget(p: &Process, key: i32, size: u64, flags: u64) -> R<u64> {
    let t = table(p)?;
    if key != 0 {
        if let Some(s) = t.segs[1..]
            .iter()
            .find(|s| s.id.load(SeqCst) != 0 && s.key.load(SeqCst) == key)
        {
            if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
                return Err(EEXIST);
            }
            if size > s.size.load(SeqCst) {
                return Err(EINVAL);
            }
            return Ok(s.id.load(SeqCst) as u64);
        }
        if flags & IPC_CREAT == 0 {
            return Err(ENOENT);
        }
    }
    if size == 0 || size > 1 << 40 {
        return Err(EINVAL);
    }
    let size = engine_cpu::mem::page_up(size);
    for (idx, s) in t.segs.iter().enumerate().skip(1) {
        if s.id.compare_exchange(0, -1, SeqCst, SeqCst).is_err() {
            continue; // in use (or being claimed: -1)
        }
        let generation = t.segs[0].id.fetch_add(1, SeqCst) as u32 % 0xff_ffff + 1;
        let id = ((generation << 7) | idx as u32) as i32;
        // SAFETY: named pagefile section; the handle is kept in CREATED.
        let h = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_EXECUTE_READWRITE,
                (size >> 32) as u32,
                size as u32,
                t.seg_name(id).as_ptr(),
            )
        };
        if h.is_null() {
            s.id.store(0, SeqCst);
            return Err(ENOMEM);
        }
        let kept = crate::sysvipc::keep(h);
        s.kept.store(kept as u64, SeqCst);
        if kept == 0 {
            CREATED.lock().unwrap().push((id, h as usize));
        } else {
            // SAFETY: our own handle; init has one now.
            unsafe { CloseHandle(h) };
        }
        let (uid, gid) = p.owner();
        s.key.store(key, SeqCst);
        s.size.store(size, SeqCst);
        s.mode.store(flags as u32 & 0o777, SeqCst);
        for (a, v) in [
            (&s.uid, uid),
            (&s.gid, gid),
            (&s.cuid, uid),
            (&s.cgid, gid),
            (&s.cpid, p.pid),
            (&s.lpid, 0),
            (&s.nattch, 0),
        ] {
            a.store(v, SeqCst);
        }
        s.ctime.store(now(), SeqCst);
        s.atime.store(0, SeqCst);
        s.dtime.store(0, SeqCst);
        s.id.store(id, SeqCst); // published last
        return Ok(id as u64);
    }
    Err(ENOSPC)
}

/// shmat(id, addr, flags) -> guest address
pub fn shmat(p: &Process, id: i32, _addr: u64, flags: u64) -> R<u64> {
    let t = table(p)?;
    let s = t.by_id(id)?;
    let ro = flags & SHM_RDONLY != 0;
    let access = if ro {
        FILE_MAP_READ
    } else {
        crate::shm::ACCESS_ALL
    };
    // SAFETY: opening the named section; the Object takes ownership of the handle.
    let h = unsafe { OpenFileMappingW(access, 0, t.seg_name(id).as_ptr()) };
    if h.is_null() {
        return Err(EINVAL); // every handle was closed: the segment is gone
    }
    let size = s.size.load(SeqCst);
    let obj = std::sync::Arc::new(engine_cpu::section::Object {
        handle: h as usize,
        ino: 0,
        size,
        write: !ro,
        exec: !ro,
    });
    let prot = if ro { 1 } else { 3 };
    let name = format!("/SYSV{:08x} (deleted)", s.key.load(SeqCst) as u32);
    let at = p
        .mem
        .map_shared(engine_cpu::mem::At::Any, size, prot, &obj, 0, &name)?;
    ATTACHED.lock().unwrap().push((at, id, size));
    s.nattch.fetch_add(1, SeqCst);
    s.lpid.store(p.pid, SeqCst);
    s.atime.store(now(), SeqCst);
    Ok(at)
}

/// shmdt(addr)
pub fn shmdt(p: &Process, addr: u64) -> R<u64> {
    let (id, size) = {
        let mut a = ATTACHED.lock().unwrap();
        let i = a.iter().position(|e| e.0 == addr).ok_or(EINVAL)?;
        let (_, id, size) = a.remove(i);
        (id, size)
    };
    p.mem.unmap(addr, size)?;
    if let Ok(s) = table(p)?.by_id(id) {
        let _ = s.nattch.try_update(SeqCst, SeqCst, |n| n.checked_sub(1));
        s.lpid.store(p.pid, SeqCst);
        s.dtime.store(now(), SeqCst);
    }
    Ok(0)
}

/// shmctl(id, cmd, buf)
pub fn shmctl(p: &Process, id: i32, cmd: u64, buf: u64) -> R<u64> {
    let t = table(p)?;
    let cmd = cmd & !0x100; // IPC_64
    match cmd {
        3 | 14 => {
            // IPC_INFO / SHM_INFO: report generous limits; returns the highest index
            if buf != 0 {
                let info: [u64; 8] = [1 << 40, 1, 4096, 1 << 30, 1 << 30, 0, 0, 0];
                write_val(&p.mem, buf, &info)?;
            }
            return Ok(SLOTS as u64 - 1);
        }
        _ => {}
    }
    let s = t.by_id(id)?;
    match cmd {
        0 => {
            // IPC_RMID: the key and id disappear now; attachments stay mapped.
            s.key.store(0, SeqCst);
            crate::sysvipc::unkeep(s.kept.swap(0, SeqCst) as usize);
            s.id.store(0, SeqCst);
            let mut c = CREATED.lock().unwrap();
            if let Some(i) = c.iter().position(|e| e.0 == id) {
                // SAFETY: our creator handle for this segment.
                unsafe { CloseHandle(c.remove(i).1 as _) };
            }
            Ok(0)
        }
        2 | 13 => {
            // IPC_STAT / SHM_STAT: struct shmid64_ds (112 bytes)
            let mut d = [0u8; 112];
            let mut put = |off: usize, v: &[u8]| d[off..off + v.len()].copy_from_slice(v);
            put(0, &s.key.load(SeqCst).to_le_bytes());
            put(4, &s.uid.load(SeqCst).to_le_bytes());
            put(8, &s.gid.load(SeqCst).to_le_bytes());
            put(12, &s.cuid.load(SeqCst).to_le_bytes());
            put(16, &s.cgid.load(SeqCst).to_le_bytes());
            put(20, &(s.mode.load(SeqCst) as u16).to_le_bytes());
            put(24, &((id >> 7) as u16).to_le_bytes()); // seq
            put(48, &s.size.load(SeqCst).to_le_bytes());
            put(56, &s.atime.load(SeqCst).to_le_bytes());
            put(64, &s.dtime.load(SeqCst).to_le_bytes());
            put(72, &s.ctime.load(SeqCst).to_le_bytes());
            put(80, &s.cpid.load(SeqCst).to_le_bytes());
            put(84, &s.lpid.load(SeqCst).to_le_bytes());
            put(88, &(s.nattch.load(SeqCst) as u64).to_le_bytes());
            crate::guest::write(&p.mem, buf, &d)?;
            Ok(if cmd == 13 { id as u64 } else { 0 })
        }
        1 => {
            // IPC_SET: uid, gid, mode from the caller's ipc64_perm
            let d: [u8; 24] = crate::guest::read_val(&p.mem, buf)?;
            s.uid
                .store(u32::from_le_bytes(d[4..8].try_into().unwrap()), SeqCst);
            s.gid
                .store(u32::from_le_bytes(d[8..12].try_into().unwrap()), SeqCst);
            s.mode
                .store(u16::from_le_bytes([d[20], d[21]]) as u32 & 0o777, SeqCst);
            s.ctime.store(now(), SeqCst);
            Ok(0)
        }
        11 | 12 => Ok(0), // SHM_LOCK / SHM_UNLOCK
        _ => Err(EINVAL),
    }
}
