//! Patched code of an image's programs and libraries, in sections that the processes of a
//! container share (D157). Memory is laid out the same way each time a program runs, so its
//! code is at the same place, and with it the changes to it and the stubs. The first process
//! makes them (`rewrite.rs`) and puts a copy on the shelf; the next ones only map it. They
//! need no memory of their own for it, and neither do their fork children.
//!
//! What lies there was made by processes of the same container, which could as well write to
//! each other's memory: nothing here has to be checked for bad intent.
//! shortcut: up to 16 MiB of code each, larger programs are shown from the file (D151).
use crate::cpu::{self, STUB_VMA};
use crate::mem::{At, GuestMemory, PAGE, page_up};
use crate::section::Object;
use engine_abi::flags::{PROT_EXEC, PROT_READ};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::System::Memory::*;

/// Where the sections are; unset = nowhere.
pub static SHELF: OnceLock<Shelf> = OnceLock::new();

pub struct Shelf {
    /// The section of this name as a handle that maps for reading and running.
    pub open: fn(&str) -> Option<usize>,
    /// A new one of so many bytes; None if there is one.
    pub make: fn(&str, u64) -> Option<usize>,
    /// Keeps it there when this process ends.
    pub keep: fn(usize),
}

/// What belongs to patched code besides its bytes.
#[derive(Default)]
pub struct Extra {
    /// Mappings with the stubs.
    pub stubs: Vec<(u64, u64)>,
    /// `syscall`s that became ud2.
    pub ud2: Vec<u64>,
}

/// Names code at an address.
pub struct Key(String);

/// First words of a section: `READY`, bytes of code, number of stub mappings and of ud2
/// sites; then these two lists. The code begins at the next page, the stubs follow it.
const HEAD: usize = 4;
const READY: u64 = 0x7761_7463_6865_6431;

/// All of a section, outside the guest's memory.
struct Window(*mut u64);

impl Window {
    fn of(section: usize, access: u32) -> Option<Window> {
        // SAFETY: maps a section we have open somewhere.
        let v = unsafe { MapViewOfFile(section as _, access, 0, 0, 0) };
        (!v.Value.is_null()).then_some(Window(v.Value.cast()))
    }

    /// The word that says the rest is complete.
    fn ready(&self) -> &AtomicU64 {
        // SAFETY: the view is page-aligned and at least a page.
        unsafe { AtomicU64::from_ptr(self.0) }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        let v = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.0.cast(),
        };
        // SAFETY: our own view.
        unsafe { UnmapViewOfFile(v) };
    }
}

fn head_len(stubs: usize, ud2: usize) -> u64 {
    page_up(((HEAD + 2 * stubs + ud2) * 8) as u64)
}

impl Key {
    /// `len` bytes at `offset` of a blob, mapped at `at`. `kind`: whatever else decides how
    /// they are patched.
    pub fn new(blob: &[u8; 32], offset: u64, len: u64, at: u64, kind: u8) -> Key {
        let mut h = Sha256::new();
        h.update(crate::plan::part(blob, offset, len));
        h.update(at.to_le_bytes());
        h.update(cpu::syscall_entry_stub().to_le_bytes()); // the stubs jump there
        h.update([kind]);
        Key(h.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }

    /// Maps the code at [at, at + len), and its stubs, if they are there: for reading, the
    /// caller makes the code executable.
    pub fn show(&self, mem: &GuestMemory, at: u64, len: u64, name: &str) -> bool {
        let Some(handle) = SHELF.get().and_then(|s| (s.open)(&self.0)) else {
            return false;
        };
        let mut o = Object {
            handle,
            ino: 0,
            id: 0,
            size: 0,
            write: false,
            exec: true,
            image: true,
        };
        let Some(w) = Window::of(handle, FILE_MAP_READ) else {
            return false;
        };
        // it may still be written
        if w.ready().load(Ordering::Acquire) != READY {
            return false;
        }
        // SAFETY: complete, so the words are there and do not change any more.
        let words = |from: usize, n: usize| unsafe { std::slice::from_raw_parts(w.0.add(from), n) };
        let &[_, code, stubs, ud2] = words(0, HEAD) else {
            return false;
        };
        let lists = words(HEAD, 2 * stubs as usize + ud2 as usize);
        let (stubs, ud2) = lists.split_at(2 * stubs as usize);
        let stubs: Vec<(u64, u64)> = stubs.as_chunks().0.iter().map(|&[a, b]| (a, b)).collect();
        if code != len {
            return false;
        }
        let mut offset = head_len(stubs.len(), ud2.len());
        o.size = offset + code + stubs.iter().map(|(a, b)| b - a).sum::<u64>();
        let o = Arc::new(o);
        let code_at = offset;
        offset += code;
        for (i, &(a, b)) in stubs.iter().enumerate() {
            let n = b - a;
            let (to, all) = (At::NoReplace(a), [(0, n)]);
            let ok = mem.map_image(to, n, STUB_VMA, &o, offset, &all).is_ok()
                && mem.protect(a, n, PROT_READ | PROT_EXEC).is_ok();
            if !ok {
                // something else is there now
                for &(a, b) in &stubs[..i] {
                    let _ = mem.unmap(a, b - a);
                }
                return false;
            }
            offset += n;
        }
        let all = [(0, len)];
        let to = At::Fixed(at);
        if mem.map_image(to, len, name, &o, code_at, &all).is_err() {
            return false; // the stubs stay without use, and the caller makes others
        }
        // now: mapping something forgets those that were there
        for &site in ud2 {
            cpu::register_ud2_site(site);
        }
        true
    }

    /// Puts the patched code at [at, at + len) on the shelf.
    ///
    /// # Safety
    /// The code and its stubs are mapped, readable, and nobody changes them now.
    pub unsafe fn publish(&self, at: u64, len: u64, x: &Extra) {
        let head = head_len(x.stubs.len(), x.ud2.len());
        let parts = [(at, at + len)].into_iter().chain(x.stubs.iter().copied());
        let size = head + parts.clone().map(|(a, b)| b - a).sum::<u64>();
        debug_assert_eq!(size % PAGE, 0);
        let Some(s) = SHELF.get() else { return };
        let Some(handle) = (s.make)(&self.0, size) else {
            return;
        };
        if let Some(w) = Window::of(handle, FILE_MAP_WRITE) {
            let lists = x.stubs.iter().flat_map(|&(a, b)| [a, b]);
            let words = [0, len, x.stubs.len() as u64, x.ud2.len() as u64];
            let words = words.into_iter().chain(lists).chain(x.ud2.iter().copied());
            for (i, v) in words.enumerate() {
                // SAFETY: `head_len` has room for all of them.
                unsafe { w.0.add(i).write(v) };
            }
            let mut to = head;
            for (a, b) in parts {
                let n = (b - a) as usize;
                // SAFETY: the caller's word for the source; the section is `size` long.
                unsafe {
                    let to = w.0.cast::<u8>().add(to as usize);
                    std::ptr::copy_nonoverlapping(a as *const u8, to, n)
                };
                to += b - a;
            }
            w.ready().store(READY, Ordering::Release);
            (s.keep)(handle);
        }
        // SAFETY: the handle `make` gave us.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle as _) };
    }
}
