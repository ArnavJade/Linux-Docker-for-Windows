//! Large runs of memory from a parent to its fork child: a section that both have for the
//! time of the fork. The parent copies in, the child copies out, each with several threads,
//! and neither gets a handle to read the memory of the other (D159).
use engine_vfs::sandbox::Owned;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

/// Room of the section at most; what is longer goes in several rounds.
const ROOM: usize = 64 << 20;
/// What a thread copies at a time.
const PIECE: usize = 4 << 20;

pub type Run = (u64, usize);

struct Piece {
    at: u64,
    len: usize,
    /// Its place in the section.
    off: usize,
}

/// The rounds in which `runs` go through a section of `room` bytes. Both sides work them out.
fn rounds(runs: &[Run], room: usize) -> Vec<Vec<Piece>> {
    let (mut all, mut off) = (vec![vec![]], 0);
    for &(at, len) in runs {
        for o in (0..len).step_by(PIECE.min(room)) {
            let n = PIECE.min(room).min(len - o);
            if off + n > room {
                all.push(vec![]);
                off = 0;
            }
            let at = at + o as u64;
            all.last_mut().unwrap().push(Piece { at, len: n, off });
            off += n;
        }
    }
    all
}

/// `one` for each piece, by up to 4 threads; whether all went well.
fn each(pieces: &[Piece], one: impl Fn(&Piece) -> bool + Sync) -> bool {
    let (next, failed) = (AtomicUsize::new(0), AtomicBool::new(false));
    let work = || {
        while let Some(p) = pieces.get(next.fetch_add(1, SeqCst)) {
            failed.fetch_or(!one(p), SeqCst);
        }
    };
    std::thread::scope(|s| {
        for _ in 1..pieces.len().min(4) {
            // no thread to be had: the others do its part
            let _ = std::thread::Builder::new().spawn_scoped(s, work);
        }
        work();
    });
    !failed.into_inner()
}

/// The section, an event "the round has been copied out", and our view.
struct Window {
    section: Owned,
    taken: Owned,
    view: usize,
    room: usize,
}

impl Window {
    fn new(section: HANDLE, taken: HANDLE, room: usize, access: u32) -> Option<Window> {
        let (section, taken) = (Owned(section), Owned(taken));
        if section.0.is_null() || taken.0.is_null() {
            return None;
        }
        // SAFETY: a live section; the result is checked.
        let view = unsafe { MapViewOfFile(section.0, access, 0, 0, room) }.Value as usize;
        (view != 0).then_some(Window {
            section,
            taken,
            view,
            room,
        })
    }

    fn make(room: usize) -> Option<Window> {
        // SAFETY: objects without a name; `new` checks the handles.
        unsafe {
            let size = room as u64;
            let (hi, lo) = ((size >> 32) as u32, size as u32);
            let null = std::ptr::null();
            let s = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null,
                PAGE_READWRITE,
                hi,
                lo,
                null.cast(),
            );
            let e = CreateEventW(null, 0, 0, null.cast());
            Window::new(s, e, room, FILE_MAP_WRITE)
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        let view = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.view as _,
        };
        // SAFETY: our own view, not used after this.
        unsafe { UnmapViewOfFile(view) };
    }
}

/// The parent's side: sends `runs` of its memory to `child`. `say` writes numbers to the pipe,
/// `give` copies a handle into the child (0 = did not work), `plain` writes a run to the pipe,
/// when there is no memory for a section.
///
/// # Safety
/// The runs are readable, and stay so.
pub unsafe fn send(
    runs: &[Run],
    child: HANDLE,
    mut say: impl FnMut(&[u64]) -> std::io::Result<()>,
    give: impl Fn(HANDLE) -> u64,
    mut plain: impl FnMut(Run) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if runs.is_empty() {
        return Ok(());
    }
    let room = runs.iter().map(|r| r.1).sum::<usize>().min(ROOM);
    let w = Window::make(room).map(|w| (give(w.section.0), give(w.taken.0), w));
    let Some((section, taken, w)) = w.filter(|w| w.0 != 0 && w.1 != 0) else {
        say(&[0])?;
        return runs.iter().try_for_each(|&r| plain(r));
    };
    say(&[section, taken, w.room as u64])?;
    for (i, round) in rounds(runs, room).iter().enumerate() {
        let hs = [w.taken.0, child];
        // SAFETY: two live handles.
        if i > 0 && unsafe { WaitForMultipleObjects(2, hs.as_ptr(), 0, INFINITE) } != WAIT_OBJECT_0
        {
            return Err(std::io::Error::other("the child ended"));
        }
        each(round, |p| {
            let to = (w.view + p.off) as *mut u8;
            // SAFETY: the contract of `send`; the pieces of a round are apart from each other.
            unsafe { std::ptr::copy_nonoverlapping(p.at as *const u8, to, p.len) };
            true
        });
        say(&[i as u64])?; // the child goes on
    }
    Ok(())
}

/// The child's side. `hear` reads a number from the pipe, `plain` a run; `put` writes memory.
pub fn receive(
    runs: &[Run],
    mut hear: impl FnMut() -> Result<u64, String>,
    mut plain: impl FnMut(Run) -> Result<(), String>,
    put: impl Fn(u64, &[u8]) -> bool + Sync,
) -> Result<(), String> {
    if runs.is_empty() {
        return Ok(());
    }
    let section = hear()?;
    if section == 0 {
        return runs.iter().try_for_each(|&r| plain(r));
    }
    let (taken, room) = (hear()?, hear()? as usize);
    let w = Window::new(section as _, taken as _, room, FILE_MAP_READ)
        .ok_or("fork: cannot map the parent's section")?;
    for round in rounds(runs, w.room) {
        hear()?;
        let ok = each(&round, |p| {
            // SAFETY: inside the view of `room` bytes; the parent waits for `taken` before it
            // writes there again.
            let b = unsafe { std::slice::from_raw_parts((w.view + p.off) as *const u8, p.len) };
            put(p.at, b)
        });
        if !ok {
            return Err("fork: cannot write the memory of the child".into());
        }
        // SAFETY: a live event.
        unsafe { SetEvent(w.taken.0) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};

    #[test]
    fn rounds_fit_and_cover() {
        let runs = [
            (0x1000, PIECE + 5),
            (0x900_0000, 3),
            (0xa00_0000, 2 * PIECE),
        ];
        for room in [PIECE, PIECE + 7, 4 * PIECE] {
            let r = rounds(&runs, room);
            assert!(r.iter().flatten().all(|p| p.off + p.len <= room));
            let sum: usize = r.iter().flatten().map(|p| p.len).sum();
            assert_eq!(sum, 3 * PIECE + 8);
        }
        let total = 3 * PIECE + 8;
        assert_eq!(rounds(&runs, total).len(), 1); // all at once: nobody waits
    }

    /// Both sides in one process: what is longer than the section arrives as well.
    #[test]
    fn memory_arrives() {
        for sizes in [vec![5000], vec![ROOM + PIECE + 11, 300_000, 1]] {
            let from: Vec<Vec<u8>> = (sizes.iter())
                .map(|&n| (0..n).map(|i| (i * 7 + i / 4096 + n) as u8).collect())
                .collect();
            let to: Vec<Vec<u8>> = sizes.iter().map(|&n| vec![0; n]).collect();
            let runs = |v: &[Vec<u8>]| -> Vec<Run> {
                v.iter().map(|b| (b.as_ptr() as u64, b.len())).collect()
            };
            let (src, dst) = (runs(&from), runs(&to));
            let (tx, rx) = channel();
            std::thread::scope(|s| {
                s.spawn(move || {
                    // SAFETY: an event that stands for the child; `src` lives as long as we do.
                    unsafe {
                        let child = Owned(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()));
                        let give = |h| {
                            let (me, mut out) = (GetCurrentProcess(), std::ptr::null_mut());
                            DuplicateHandle(me, h, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS);
                            out as u64
                        };
                        let say = |v: &[u64]| {
                            v.iter().for_each(|&v| tx.send(v).unwrap());
                            Ok(())
                        };
                        send(&src, child.0, say, give, |_| panic!("no section")).unwrap();
                    }
                });
                let put = |at: u64, b: &[u8]| {
                    // SAFETY: a piece of `to`, which only this thread's helpers write.
                    unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), at as *mut u8, b.len()) };
                    true
                };
                receive(&dst, || Ok(rx.recv().unwrap()), |_| panic!(), put).unwrap();
            });
            assert!(from == to);
        }
    }
}
