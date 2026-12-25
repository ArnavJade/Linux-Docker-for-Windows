//! The bytes of an open regular file. Each open or create of an NTFS file costs 1 ms and
//! more (virus scanners look at it), so small files are kept in the layer's database:
//! those of an image a second time beside their blob, new ones only there, in the record
//! (`Data::Inline`), until they grow, are written often or somebody needs a handle.
use crate::inode::{Data, Inode};
use crate::layer::Layer;
use crate::overlay::{Res, io_errno, now, sys_time};
use crate::sandbox::Owned;
use crate::sparse;
use engine_abi::errno::ENOENT;
use std::fs::File;
use std::io;
use std::os::windows::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

/// Largest file in a database.
pub const MAX: usize = 16 << 10;
/// A commit costs 0.3 ms, a write to an open file 10 us: the next write makes one.
const MAX_WRITES: u32 = 2;

pub struct Body {
    file: OnceLock<File>,
    small: Option<Small>,
    /// The file reached this far when we last looked: a write that begins near it or before it
    /// leaves no hole, and nobody has to be asked. Too high (another one cut the file) only
    /// costs a hole.
    end: AtomicU64,
}

enum Small {
    /// Of an image: never changes. The blob has the same bytes.
    Image { bytes: Vec<u8>, blob: PathBuf },
    /// In the upper layer; any process may change it, or move it to a file.
    Upper {
        layer: Arc<Layer>,
        ino: u64,
        write: bool,
        writes: AtomicU32,
        /// Tells an unlink that the file is in use.
        hold: Owned,
    },
}

impl From<File> for Body {
    fn from(f: File) -> Body {
        Body {
            file: OnceLock::from(f),
            small: None,
            end: AtomicU64::new(0),
        }
    }
}

impl Body {
    pub(crate) fn image(bytes: Vec<u8>, blob: PathBuf) -> Body {
        Body {
            file: OnceLock::new(),
            small: Some(Small::Image { bytes, blob }),
            end: AtomicU64::new(0),
        }
    }

    pub(crate) fn upper(layer: Arc<Layer>, ino: u64, write: bool, hold: Owned) -> Body {
        Body {
            file: OnceLock::new(),
            small: Some(Small::Upper {
                layer,
                ino,
                write,
                writes: AtomicU32::new(0),
                hold,
            }),
            end: AtomicU64::new(0),
        }
    }

    /// The host file. One that was in the database is written to disk first.
    pub fn file(&self) -> Res<&File> {
        if let Some(f) = self.file.get() {
            return Ok(f);
        }
        let open = |p: &PathBuf, write| {
            let f = File::options().read(true).write(write).open(p);
            f.map_err(|e| io_errno(&e))
        };
        let f = match self.small.as_ref().expect("a body has a file or is small") {
            Small::Image { blob, .. } => open(blob, false)?,
            Small::Upper {
                layer, ino, write, ..
            } => open(&layer.spill(*ino)?, *write)?,
        };
        Ok(self.file.get_or_init(|| f))
    }

    /// The handle, if there is one already.
    pub fn opened(&self) -> Option<&File> {
        self.file.get()
    }

    /// What another process needs to go on with a small file of the upper layer.
    pub fn hold(&self) -> Option<&Owned> {
        match &self.small {
            Some(Small::Upper { hold, .. }) if self.file.get().is_none() => Some(hold),
            _ => None,
        }
    }

    /// The bytes, if they are in the database now: `f` gets them.
    pub fn small<T>(&self, f: impl FnOnce(&[u8]) -> T) -> Res<Option<T>> {
        if self.file.get().is_some() {
            return Ok(None);
        }
        Ok(match &self.small {
            Some(Small::Image { bytes, .. }) => Some(f(bytes)),
            Some(Small::Upper { layer, ino, .. }) => {
                match layer.inode(*ino).map_err(|e| io_errno(&e))? {
                    Some(Inode {
                        data: Data::Inline(b),
                        ..
                    }) => Some(f(&b)),
                    _ => None,
                }
            }
            None => None,
        })
    }

    pub fn size(&self) -> u64 {
        if let Ok(Some(n)) = self.small(|b| b.len() as u64) {
            return n;
        }
        let md = self.file().ok().and_then(|f| f.metadata().ok());
        md.map_or(0, |m| m.len())
    }

    /// The size, and how much of it takes no space.
    pub fn size_holes(&self) -> (u64, u64) {
        if let Ok(Some(n)) = self.small(|b| b.len() as u64) {
            return (n, 0);
        }
        let Ok(f) = self.file() else {
            return (0, 0);
        };
        let holes = |m: std::fs::Metadata| (m.len(), sparse::holes(&m, || f.try_clone()));
        f.metadata().map_or((0, 0), holes)
    }

    /// How much space [from, to) would still need, if the file is sparse; else 0.
    pub fn missing(&self, from: u64, to: u64) -> u64 {
        match self.file.get().map(|f| (f, f.metadata())) {
            Some((f, Ok(m))) if sparse::is_sparse(&m) => {
                let end = to.min(m.len()).max(from);
                sparse::holes_in(f, from, end) + (to - end)
            }
            _ => 0,
        }
    }

    /// lseek(SEEK_DATA), or with `hole` SEEK_HOLE, None = ENXIO.
    pub fn seek(&self, at: u64, hole: bool) -> Res<Option<u64>> {
        if let Some(n) = self.small(|b| b.len() as u64)? {
            return Ok((at < n).then_some(if hole { n } else { at }));
        }
        sparse::seek(self.file()?, at, hole).map_err(|e| io_errno(&e))
    }

    /// Data or the new end is about to come at `at`: a file that ends far before it becomes
    /// sparse.
    fn leave_hole(&self, f: &File, at: u64) -> io::Result<()> {
        let len = f.metadata()?.len();
        self.end.store(len, Relaxed);
        if at.saturating_sub(len) < sparse::UNIT {
            return Ok(());
        }
        sparse::set(f)
    }

    /// Before the host file gets the size `len`. `holes`: what is added need not have space.
    /// An error does not matter to the new size.
    pub fn resizing(&self, len: u64, holes: bool) -> io::Result<()> {
        self.end.store(0, Relaxed);
        match self.file.get() {
            Some(f) if holes && len >= sparse::UNIT => self.leave_hole(f, len),
            Some(f) if !holes => sparse::clear_empty(f),
            _ => Ok(()),
        }
    }

    /// Changes the bytes in the database; false: they are, or have to be, in a file.
    fn change(&self, f: impl FnOnce(&mut Vec<u8>) -> bool) -> Res<bool> {
        let (None, Some(Small::Upper { layer, ino, .. })) = (self.file.get(), &self.small) else {
            return Ok(false);
        };
        let r = layer.write(|w| {
            let Some(mut i) = w.inode(*ino)? else {
                return Err(io::Error::from_raw_os_error(2));
            };
            let Data::Inline(b) = &mut i.data else {
                return Ok(false);
            };
            if !f(b) {
                return Ok(false);
            }
            i.size = b.len() as u64;
            (i.mtime, i.mtime_nsec) = now();
            (i.ctime, i.ctime_nsec) = (i.mtime, i.mtime_nsec);
            w.put_inode(*ino, &i)?;
            Ok(true)
        });
        r.map_err(|e| io_errno(&e))
    }

    /// Writes at `at` (u64::MAX: at the end).
    pub fn write_at(&self, buf: &[u8], at: u64) -> Res<usize> {
        let few = match &self.small {
            Some(Small::Upper { writes, .. }) => writes.fetch_add(1, Relaxed) < MAX_WRITES,
            _ => false,
        };
        let done = few
            && buf.len() <= MAX
            && self.change(|b| {
                let from = if at == u64::MAX { b.len() as u64 } else { at };
                if from > (MAX - buf.len()) as u64 {
                    return false;
                }
                let end = from as usize + buf.len();
                if !buf.is_empty() && b.len() < end {
                    b.resize(end, 0);
                }
                if !buf.is_empty() {
                    b[from as usize..end].copy_from_slice(buf);
                }
                true
            })?;
        if done {
            return Ok(buf.len());
        }
        let f = self.file()?;
        if at == u64::MAX || buf.is_empty() {
            return f.seek_write(buf, at).map_err(|e| io_errno(&e));
        }
        if at >= self.end.load(Relaxed).saturating_add(sparse::UNIT) {
            let _ = self.leave_hole(f, at); // else the gap takes space
        }
        let n = f.seek_write(buf, at).map_err(|e| io_errno(&e))?;
        if at + n as u64 > self.end.load(Relaxed) {
            self.end.store(at + n as u64, Relaxed);
        }
        Ok(n)
    }

    /// Changes the size in the database; false: the file's has to be changed.
    pub fn resize(&self, len: u64) -> Res<bool> {
        if len > MAX as u64 {
            return Ok(false);
        }
        self.change(|b| {
            b.resize(len as usize, 0);
            true
        })
    }

    /// The file was written to: mtime.
    pub fn touch(&self) -> Res<()> {
        if !self.change(|_| true)? {
            let _ = self.file()?.set_modified(std::time::SystemTime::now());
        }
        Ok(())
    }
}

impl Layer {
    /// Moves the bytes of `ino` from the database to its file, which is returned.
    pub(crate) fn spill(&self, ino: u64) -> Res<PathBuf> {
        let p = self.data_file(ino).ok_or(ENOENT)?;
        let write = |w: &mut crate::layer::Writer| {
            let Some(mut i) = w.inode(ino)? else {
                return Err(io::Error::from_raw_os_error(2));
            };
            if let Data::Inline(b) = &i.data {
                let mut f = File::create(&p)?;
                io::Write::write_all(&mut f, b)?;
                f.set_modified(sys_time(i.mtime, i.mtime_nsec))?;
                i.data = Data::Upper;
                w.put_inode(ino, &i)?;
            }
            Ok(())
        };
        // most often another process has done it
        match self.inode(ino) {
            Ok(Some(i)) if !matches!(i.data, Data::Inline(_)) => {}
            _ => self.write(write).map_err(|e| io_errno(&e))?,
        }
        Ok(p)
    }
}
