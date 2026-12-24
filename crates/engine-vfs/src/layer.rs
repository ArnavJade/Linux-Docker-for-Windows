//! One filesystem layer = a redb B+tree of POSIX inodes + directory entries.
//! Lower (image) layers are immutable and opened read-only; the container upper
//! layer uses the same schema and is writable (file bytes in `upper/<ino_hex>`).
use crate::inode::Sha256;
use crate::inode::{Data, Inode};
use crate::store::Store;
use engine_abi::flags::*;
use redb::backends::FileBackend;
use redb::{
    Builder, ConcurrencyMode, Database, ReadOnlyDatabase, ReadTransaction, ReadableDatabase,
    ReadableTable, Table, TableDefinition,
};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::gate::{Gate, GateGuard};
use crate::quota::Quota;
use std::collections::HashMap;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex, OnceLock};

pub const INODES: TableDefinition<u64, &[u8]> = TableDefinition::new("inodes");
/// (parent ino, raw name bytes) -> child ino; WHITEOUT marks an overlay tombstone.
pub const DIRENTS: TableDefinition<(u64, &[u8]), u64> = TableDefinition::new("dirents");
pub const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Image layers: the bytes of small files again (body.rs). Layers of older versions have none.
const SMALL_FILES: TableDefinition<u64, &[u8]> = TableDefinition::new("small");
pub const ROOT_INO: u64 = 1;
pub const WHITEOUT: u64 = 0;

pub(crate) fn dberr(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(e)
}

enum Db {
    Ro(ReadOnlyDatabase),
    /// An image layer, opened when it is first read.
    Later(PathBuf, OnceLock<ReadOnlyDatabase>),
    Rw(Database),
    /// Only while the layer is dropped.
    Closed,
}

/// Closing takes redb's file locks and writes, like a transaction: a process frozen there
/// (`docker pause`) outside the gate would block all others who open the file.
impl Drop for Layer {
    fn drop(&mut self) {
        let _g = self.gate.as_ref().and_then(|g| g.enter().ok());
        self.db = Db::Closed;
    }
}

pub struct Layer {
    db: Db,
    /// Upper layers only: directory holding file bytes named by inode hex.
    pub upper_dir: Option<PathBuf>,
    /// Layers somebody writes to: cross-process lock held around every transaction (F31).
    pub(crate) gate: Option<Gate>,
    /// Upper layers only: the size limit, if it has one.
    pub quota: Option<Arc<Quota>>,
    cache: Mutex<Cache>,
}

/// What the database said when `commits` was the count of its gate. Reading it costs 40 us,
/// and each part of a path is asked for in each layer.
#[derive(Default)]
struct Cache {
    commits: u64,
    inodes: HashMap<u64, Option<Inode>>,
    dirents: HashMap<(u64, Vec<u8>), Option<u64>>,
    /// Bytes of files in `inodes`.
    bytes: usize,
}

impl Cache {
    fn put(&mut self, ino: u64, i: &Option<Inode>) {
        if let Some(Data::Inline(b)) = i.as_ref().map(|i| &i.data) {
            self.bytes += b.len();
        }
        self.inodes.insert(ino, i.clone());
    }
}

/// Entries that a cache holds before it starts again, and bytes of files.
const MAX_CACHED: usize = 50_000;
const MAX_BYTES: usize = 16 << 20;

/// Opens an upper layer's database, FILE_FLAG_WRITE_THROUGH (see `WriteThrough`) unless
/// nobody wants it after a power loss.
fn open_db(
    path: &Path,
    options: &std::fs::OpenOptions,
    scratch: bool,
) -> io::Result<std::fs::File> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    crate::sandbox::open_in(dir, name.as_ref(), options, !scratch)
}

/// Was the process killed that made this database? redb writes the magic number last, when all
/// else is on the disk, and refuses a file without it: the container would never start again.
/// Nothing can have been stored in it yet. (Other wrong contents stay an error.)
fn unfinished(db: &std::fs::File) -> io::Result<bool> {
    use std::os::windows::fs::FileExt;
    let mut magic = [0; 9];
    let n = db.seek_read(&mut magic, 0)?;
    Ok(n > 0 && magic == [0; 9])
}

fn quota_of(db: &Path, files: Option<&PathBuf>) -> io::Result<Option<Arc<Quota>>> {
    let (Some(dir), Some(files)) = (db.parent(), files) else {
        return Ok(None);
    };
    Ok(Quota::open(dir, files.clone())?.map(Arc::new))
}

impl Layer {
    pub fn open_ro(path: &Path) -> io::Result<Layer> {
        let l = Self::open_later(path);
        l.open()?;
        Ok(l)
    }

    /// `open_ro` that opens the file when it is needed; what then goes wrong is the error of
    /// that call, and the next one tries again.
    pub fn open_later(path: &Path) -> Layer {
        Layer {
            db: Db::Later(path.to_path_buf(), OnceLock::new()),
            upper_dir: None,
            gate: None, // immutable: no writer to exclude
            quota: None,
            cache: Default::default(),
        }
    }

    /// Opens a layer of `open_later`, if it is not open yet.
    pub(crate) fn open(&self) -> io::Result<()> {
        if let Db::Later(path, db) = &self.db
            && db.get().is_none()
        {
            // a second thread may do the same now: the file is only read, and one of the two goes
            // (a layer that is not there is not "no such file" for the one who looks for a file)
            let file = std::fs::File::open(path).map_err(dberr)?;
            let file = Unchanging(FileBackend::new(file));
            let new = Builder::new().open_read_only_with_backend(file);
            let _ = db.set(new.map_err(dberr)?);
        }
        Ok(())
    }

    /// Opens a layer that others may be writing to, for reading.
    pub fn open_shared_ro(path: &Path, upper_dir: PathBuf) -> io::Result<Layer> {
        let gate = Gate::for_db(path)?;
        let held = gate.enter()?;
        let mut b = Builder::new();
        b.set_concurrency_mode(ConcurrencyMode::MultiWriter);
        let file = open_db(path, std::fs::OpenOptions::new().read(true), false)?;
        let db = b.open_read_only_with_backend(FileBackend::new(file));
        let db = Db::Ro(db.map_err(dberr)?);
        drop(held);
        Ok(Layer {
            db,
            quota: quota_of(path, Some(&upper_dir))?,
            upper_dir: Some(upper_dir),
            gate: Some(gate),
            cache: Default::default(),
        })
    }

    /// Creates (or opens) a writable layer DB. `upper_dir` is where Data::Upper bytes live.
    pub fn open_rw(path: &Path, upper_dir: Option<PathBuf>) -> io::Result<Layer> {
        Self::open_upper(path, upper_dir, false)
    }

    /// `open_rw`; `scratch`: of a container that is deleted when it ends.
    pub fn open_upper(path: &Path, upper_dir: Option<PathBuf>, scratch: bool) -> io::Result<Layer> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        if !path.exists() {
            drop(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)?,
            );
        }
        let gate = Gate::for_db(path)?; // canonical path: the file must exist
        let held = gate.enter()?; // the open and the root-inode write run alone
        let mut b = Builder::new();
        b.set_concurrency_mode(ConcurrencyMode::MultiWriter);
        let db = if upper_dir.is_some() {
            let file = {
                let rw = std::fs::OpenOptions::new().read(true).write(true).clone();
                open_db(path, &rw, scratch)?
            };
            if unfinished(&file)? {
                file.set_len(0)?;
            }
            b.create_with_backend(WriteThrough(FileBackend::new(file)))
        } else {
            b.create(path) // image import: one big commit, synced once
        }
        .map_err(dberr)?;
        if let Some(d) = &upper_dir {
            std::fs::create_dir_all(d)?;
        }
        let mut l = Layer {
            db: Db::Rw(db),
            quota: quota_of(path, upper_dir.as_ref())?,
            upper_dir,
            gate: None,
            cache: Default::default(),
        };
        // each process of a container opens its layer, and a commit waits for the disk
        // (an error: a new database without tables)
        if !matches!(l.inode(ROOT_INO), Ok(Some(_))) {
            l.write(|w| {
                if w.inode(ROOT_INO)?.is_none() {
                    w.put_inode(ROOT_INO, &Inode::dir(0o755))?;
                }
                Ok(())
            })?;
        }
        drop(held);
        l.gate = Some(gate);
        Ok(l)
    }

    /// Enters the gate (writable layers only); recursive for this thread.
    pub(crate) fn gated(&self) -> io::Result<Option<GateGuard<'_>>> {
        self.gate.as_ref().map(Gate::enter).transpose()
    }

    fn rtx(&self) -> io::Result<ReadTransaction> {
        self.open()?;
        match &self.db {
            Db::Ro(d) => d.begin_read(),
            Db::Later(_, d) => d.get().expect("just opened").begin_read(),
            Db::Rw(d) => d.begin_read(),
            Db::Closed => unreachable!(),
        }
        .map_err(dberr)
    }

    /// Answers from the cache with `hit`, or asks the database with `load` and tells the
    /// cache with `keep`.
    fn read<T>(
        &self,
        hit: impl FnOnce(&Cache) -> Option<T>,
        load: impl FnOnce(&ReadTransaction) -> io::Result<T>,
        keep: impl FnOnce(&mut Cache, &T),
    ) -> io::Result<T> {
        let commits = self.gate.as_ref().map(Gate::commits);
        // a writable layer without a gate is one that is being imported
        let cached = commits.is_some() || matches!(self.db, Db::Ro(_) | Db::Later(..));
        let n = commits.map_or(0, |c| c.load(SeqCst));
        if cached && n.is_multiple_of(2) {
            let c = self.cache.lock().unwrap();
            if c.commits == n
                && let Some(t) = hit(&c)
            {
                return Ok(t);
            }
        }
        let _g = self.gated()?; // declared first: dropped after the transaction
        // odd although we have the gate: a writer was killed
        let n = commits.map_or(0, |c| (c.fetch_add(c.load(SeqCst) % 2, SeqCst) + 1) & !1);
        let t = load(&self.rtx()?)?;
        if cached {
            let mut c = self.cache.lock().unwrap();
            let full = c.inodes.len() + c.dirents.len() > MAX_CACHED || c.bytes > MAX_BYTES;
            if c.commits != n || full {
                *c = Cache::default();
                c.commits = n;
            }
            keep(&mut c, &t);
        }
        Ok(t)
    }

    pub fn inode(&self, ino: u64) -> io::Result<Option<Inode>> {
        self.read(
            |c| c.inodes.get(&ino).cloned(),
            |tx| {
                let t = tx.open_table(INODES).map_err(dberr)?;
                let r = t.get(ino).map_err(dberr)?;
                Ok(r.and_then(|g| Inode::decode(g.value())))
            },
            |c, i| c.put(ino, i),
        )
    }

    /// The bytes of file `ino` of an image layer, if they are kept here.
    pub(crate) fn small_file(&self, ino: u64) -> Option<Vec<u8>> {
        let _g = self.gated().ok()?; // declared first: dropped after the transaction
        let t = self.rtx().ok()?.open_table(SMALL_FILES).ok()?;
        Some(t.get(ino).ok()??.value().to_vec())
    }

    /// Adds every blob a file here refers to; an unreadable inode is an error.
    pub fn blobs(
        &self,
        out: &mut std::collections::HashSet<crate::inode::Sha256>,
    ) -> io::Result<()> {
        let _g = self.gated()?; // declared first: dropped after the transaction
        let t = self.rtx()?.open_table(INODES).map_err(dberr)?;
        for r in t.iter().map_err(dberr)? {
            let (k, v) = r.map_err(dberr)?;
            let i = Inode::decode(v.value())
                .ok_or_else(|| io::Error::other(format!("bad inode {}", k.value())))?;
            if let Data::Blob(h) = i.data {
                out.insert(h);
            }
        }
        Ok(())
    }

    /// Sum of the regular-file sizes (the layer's uncompressed size, docker's image `Size`).
    pub fn total_size(&self) -> io::Result<u64> {
        let _g = self.gated()?; // declared first: dropped after the transaction
        let t = self.rtx()?.open_table(INODES).map_err(dberr)?;
        let mut n = 0;
        for r in t.iter().map_err(dberr)? {
            let (_, v) = r.map_err(dberr)?;
            if let Some(i) = Inode::decode(v.value()).filter(Inode::is_reg) {
                n += i.size;
            }
        }
        Ok(n)
    }

    pub fn lookup(&self, parent: u64, name: &[u8]) -> io::Result<Option<u64>> {
        self.read(
            |c| c.dirents.get(&(parent, name.to_vec())).copied(),
            |tx| {
                let t = tx.open_table(DIRENTS).map_err(dberr)?;
                let r = t.get((parent, name)).map_err(dberr)?;
                Ok(r.map(|g| g.value()))
            },
            |c, d| {
                c.dirents.insert((parent, name.to_vec()), *d);
            },
        )
    }

    /// A dirent and its child's inode from one read transaction, so a concurrent
    /// rename-over or unlink cannot fall between the two reads.
    pub fn lookup_inode(
        &self,
        parent: u64,
        name: &[u8],
    ) -> io::Result<Option<(u64, Option<Inode>)>> {
        self.read(
            |c| match *c.dirents.get(&(parent, name.to_vec()))? {
                None => Some(None),
                Some(WHITEOUT) => Some(Some((WHITEOUT, None))),
                Some(ino) => Some(Some((ino, c.inodes.get(&ino)?.clone()))),
            },
            |tx| {
                let d = tx.open_table(DIRENTS).map_err(dberr)?;
                let Some(c) = d.get((parent, name)).map_err(dberr)?.map(|g| g.value()) else {
                    return Ok(None);
                };
                if c == WHITEOUT {
                    return Ok(Some((c, None)));
                }
                let t = tx.open_table(INODES).map_err(dberr)?;
                let r = t.get(c).map_err(dberr)?;
                Ok(Some((c, r.and_then(|g| Inode::decode(g.value())))))
            },
            |c, r| {
                let ino = r.as_ref().map(|r| r.0);
                c.dirents.insert((parent, name.to_vec()), ino);
                if let Some((ino, i)) = r.as_ref().filter(|r| r.0 != WHITEOUT) {
                    c.put(*ino, i);
                }
            },
        )
    }

    /// Entries of `parent` sorted by name (whiteouts included as WHITEOUT).
    pub fn list(&self, parent: u64) -> io::Result<Vec<(Vec<u8>, u64)>> {
        let _g = self.gated()?; // declared first: dropped after the transaction
        let t = self.rtx()?.open_table(DIRENTS).map_err(dberr)?;
        let lo: (u64, &[u8]) = (parent, &[]);
        let hi: (u64, &[u8]) = (parent + 1, &[]);
        let mut out = Vec::new();
        for e in t.range(lo..hi).map_err(dberr)? {
            let (k, v) = e.map_err(dberr)?;
            out.push((k.value().1.to_vec(), v.value()));
        }
        Ok(out)
    }

    pub fn write<R>(&self, f: impl FnOnce(&mut Writer) -> io::Result<R>) -> io::Result<R> {
        let Db::Rw(db) = &self.db else {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        };
        let _g = self.gated()?;
        let tx = db.begin_write().map_err(dberr)?;
        let (r, (doomed, changed)) = {
            let mut w = Writer {
                inodes: tx.open_table(INODES).map_err(dberr)?,
                dirents: tx.open_table(DIRENTS).map_err(dberr)?,
                meta: tx.open_table(META).map_err(dberr)?,
                small: match self.upper_dir {
                    None => Some(tx.open_table(SMALL_FILES).map_err(dberr)?),
                    Some(_) => None,
                },
                doomed: Vec::new(),
                changed: Cache::default(),
            };
            let r = f(&mut w)?;
            (r, (std::mem::take(&mut w.doomed), w.changed))
        };
        let commits = self.gate.as_ref().map(Gate::commits);
        let before = commits.map(|c| c.load(SeqCst));
        if let Some(c) = commits {
            c.fetch_or(1, SeqCst); // it is already, if a writer was killed
        }
        let done = tx.commit().map_err(dberr);
        if let Some(c) = commits {
            c.fetch_add(1, SeqCst);
        }
        done?;
        if let (Some(c), Some(before)) = (commits, before) {
            // what this process knew is still true, but for what it has just changed
            let mut known = self.cache.lock().unwrap();
            if known.commits == before {
                changed.inodes.iter().for_each(|(k, i)| known.put(*k, i));
                known.dirents.extend(changed.dirents);
                known.commits = c.load(SeqCst);
            }
        }
        // Opened with FILE_SHARE_DELETE, so open FDs keep reading unlinked data.
        // A kill right here leaves orphan data files (space only); inos are never reused.
        for ino in doomed {
            if let Some(p) = self.data_file(ino) {
                if let Some(q) = &self.quota {
                    let len = std::fs::metadata(&p).map_or(0, |m| m.len());
                    let _ = q.resize(len, 0);
                }
                let _ = std::fs::remove_file(p);
            }
        }
        Ok(r)
    }

    /// Host file holding upper inode `ino`'s bytes (Data::Upper).
    pub fn data_file(&self, ino: u64) -> Option<PathBuf> {
        Some(self.upper_dir.as_ref()?.join(format!("{ino:016x}")))
    }
}

/// C-G14: the upper layer's file is opened FILE_FLAG_WRITE_THROUGH, so every write
/// (and the metadata change it causes) reaches the disk before WriteFile returns, in
/// order; redb's per-commit FlushFileBuffers is then redundant and skipped. Commits stay
/// crash-consistent at a fraction of the cost (see HANDOFF / commitbench example).
/// (redb 5 refuses `Durability::None` on multi-process databases, and skipping the
/// flush on a cached handle would let a power loss tear its commit protocol.)
#[derive(Debug)]
struct WriteThrough(FileBackend);

type B<T> = Result<T, redb::BackendError>;
type Bd = std::ops::Bound<u64>;

impl redb::StorageBackend for WriteThrough {
    fn len(&self) -> B<u64> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> B<()> {
        self.0.read(offset, out)
    }
    fn set_len(&self, len: u64) -> B<()> {
        self.0.set_len(len)
    }
    fn sync_data(&self) -> B<()> {
        Ok(()) // every write was already written through
    }
    fn write(&self, offset: u64, data: &[u8]) -> B<()> {
        self.0.write(offset, data)
    }
    fn close(&self) -> B<()> {
        self.0.close()
    }
    fn try_lock_range(&self, s: Bd, e: Bd) -> B<bool> {
        self.0.try_lock_range(s, e)
    }
    fn try_lock_shared_range(&self, s: Bd, e: Bd) -> B<bool> {
        self.0.try_lock_shared_range(s, e)
    }
    fn lock_range(&self, s: Bd, e: Bd) -> B<()> {
        self.0.lock_range(s, e)
    }
    fn lock_shared_range(&self, s: Bd, e: Bd) -> B<()> {
        self.0.lock_shared_range(s, e)
    }
    fn unlock_range(&self, s: Bd, e: Bd) -> B<()> {
        self.0.unlock_range(s, e)
    }
    fn query_lock_range(&self, s: Bd, e: Bd) -> B<bool> {
        self.0.query_lock_range(s, e)
    }
}

/// The file of an image layer. Nobody ever writes to it (it is made under another name), so
/// nobody has to be kept out. redb's locks did that all the same: a process that `docker
/// pause` froze while it had one stopped every container with a layer of that image.
#[derive(Debug)]
struct Unchanging(FileBackend);

impl redb::StorageBackend for Unchanging {
    fn len(&self) -> B<u64> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> B<()> {
        self.0.read(offset, out)
    }
    fn set_len(&self, _: u64) -> B<()> {
        Err(redb::BackendError::Unsupported)
    }
    fn sync_data(&self) -> B<()> {
        Ok(())
    }
    fn write(&self, _: u64, _: &[u8]) -> B<()> {
        Err(redb::BackendError::Unsupported)
    }
    fn close(&self) -> B<()> {
        self.0.close()
    }
    fn try_lock_range(&self, _: Bd, _: Bd) -> B<bool> {
        Ok(true)
    }
    fn try_lock_shared_range(&self, _: Bd, _: Bd) -> B<bool> {
        Ok(true)
    }
    fn lock_range(&self, _: Bd, _: Bd) -> B<()> {
        Ok(())
    }
    fn lock_shared_range(&self, _: Bd, _: Bd) -> B<()> {
        Ok(())
    }
    fn unlock_range(&self, _: Bd, _: Bd) -> B<()> {
        Ok(())
    }
    fn query_lock_range(&self, _: Bd, _: Bd) -> B<bool> {
        Ok(false)
    }
}

pub struct Writer<'t> {
    inodes: Table<'t, u64, &'static [u8]>,
    dirents: Table<'t, (u64, &'static [u8]), u64>,
    meta: Table<'t, &'static str, u64>,
    small: Option<Table<'t, u64, &'static [u8]>>,
    /// Inodes whose upper data file goes once the transaction has committed: a
    /// kill before the commit must not leave a dirent without its data.
    pub doomed: Vec<u64>,
    /// What this transaction has written.
    changed: Cache,
}

impl Writer<'_> {
    pub fn inode(&self, ino: u64) -> io::Result<Option<Inode>> {
        Ok(self
            .inodes
            .get(ino)
            .map_err(dberr)?
            .and_then(|g| Inode::decode(g.value())))
    }
    pub fn put_inode(&mut self, ino: u64, n: &Inode) -> io::Result<()> {
        self.inodes
            .insert(ino, n.encode().as_slice())
            .map_err(dberr)?;
        self.changed.put(ino, &Some(n.clone()));
        Ok(())
    }
    /// Keeps the bytes of a file of an image layer, if they are few.
    pub(crate) fn keep_small(&mut self, ino: u64, data: &[u8]) -> io::Result<()> {
        if let Some(t) = &mut self.small
            && (1..=crate::body::MAX).contains(&data.len())
        {
            t.insert(ino, data).map_err(dberr)?;
        }
        Ok(())
    }
    pub fn remove_inode(&mut self, ino: u64) -> io::Result<()> {
        self.inodes.remove(ino).map_err(dberr)?;
        self.changed.put(ino, &None);
        Ok(())
    }
    pub fn lookup(&self, parent: u64, name: &[u8]) -> io::Result<Option<u64>> {
        Ok(self
            .dirents
            .get((parent, name))
            .map_err(dberr)?
            .map(|g| g.value()))
    }
    pub fn set_dirent(&mut self, parent: u64, name: &[u8], ino: u64) -> io::Result<()> {
        self.dirents.insert((parent, name), ino).map_err(dberr)?;
        let key = (parent, name.to_vec());
        self.changed.dirents.insert(key, Some(ino));
        Ok(())
    }
    pub fn remove_dirent(&mut self, parent: u64, name: &[u8]) -> io::Result<()> {
        self.dirents.remove((parent, name)).map_err(dberr)?;
        self.changed.dirents.insert((parent, name.to_vec()), None);
        Ok(())
    }
    /// Entries of `parent` as seen by this transaction (see `Layer::list`).
    pub fn list(&self, parent: u64) -> io::Result<Vec<(Vec<u8>, u64)>> {
        let lo: (u64, &[u8]) = (parent, &[]);
        let hi: (u64, &[u8]) = (parent + 1, &[]);
        let mut out = Vec::new();
        for e in self.dirents.range(lo..hi).map_err(dberr)? {
            let (k, v) = e.map_err(dberr)?;
            out.push((k.value().1.to_vec(), v.value()));
        }
        Ok(out)
    }
    pub fn has_children(&self, parent: u64) -> io::Result<bool> {
        let lo: (u64, &[u8]) = (parent, &[]);
        let hi: (u64, &[u8]) = (parent + 1, &[]);
        Ok(self.dirents.range(lo..hi).map_err(dberr)?.next().is_some())
    }
    pub fn alloc_ino(&mut self) -> io::Result<u64> {
        let next = self
            .meta
            .get("next_ino")
            .map_err(dberr)?
            .map(|g| g.value())
            .unwrap_or(ROOT_INO + 1);
        self.meta.insert("next_ino", next + 1).map_err(dberr)?;
        Ok(next)
    }
}

/// Splits a tar path into components, dropping "" and "."; rejects ".." (ZipSlip).
pub fn split_path(p: &[u8]) -> io::Result<Vec<&[u8]>> {
    let mut out = Vec::new();
    for c in p.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("path escapes root: {}", String::from_utf8_lossy(p)),
                ));
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

pub fn makedev(major: u64, minor: u64) -> u64 {
    ((major & 0xffff_f000) << 32)
        | ((major & 0xfff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0xff)
}

#[derive(Debug, Default)]
pub struct ExtractStats {
    pub entries: u64,
    pub whiteouts: u64,
    pub bytes: u64,
    pub skipped: Vec<String>,
}

/// Walks existing directories from root without creating anything.
fn walk(w: &Writer, comps: &[&[u8]]) -> io::Result<Option<u64>> {
    let mut cur = ROOT_INO;
    for c in comps {
        match w.lookup(cur, c)? {
            Some(i) if i != WHITEOUT => cur = i,
            _ => return Ok(None),
        }
    }
    Ok(Some(cur))
}

fn mkdir_p(w: &mut Writer, comps: &[&[u8]]) -> io::Result<u64> {
    let mut cur = ROOT_INO;
    for c in comps {
        cur = match w.lookup(cur, c)? {
            Some(i) if i != WHITEOUT && w.inode(i)?.is_some_and(|n| n.is_dir()) => i,
            _ => {
                let i = w.alloc_ino()?;
                w.put_inode(i, &Inode::dir(0o755))?;
                w.set_dirent(cur, c, i)?;
                i
            }
        };
    }
    Ok(cur)
}

/// Extracts an uncompressed OCI layer tar stream into a new layer DB at `db_path`
/// (written to a temp file then renamed, so a crash never leaves a half layer).
/// Regular file payloads go to the content-addressed blob store.
pub fn extract_tar(store: &Store, stream: impl Read, db_path: &Path) -> io::Result<ExtractStats> {
    let _using = store.using_blobs()?;
    let tmp = store.tmp_path("layer");
    let layer = Layer::open_rw(&tmp, None)?;
    let stats = layer.write(|w| extract_into(store, stream, w))?;
    drop(layer);
    std::fs::rename(&tmp, db_path)?;
    Ok(stats)
}

/// Gives the layer `db` of an older version its copies of small files, once (1 s for 5000).
/// `say` hears how many before.
pub fn add_small(store: &Store, db: &Path, say: impl FnOnce(usize)) -> io::Result<()> {
    let old = Layer::open_ro(db)?;
    let tx = old.rtx()?;
    if tx.open_table(SMALL_FILES).is_ok() {
        return Ok(());
    }
    let _using = store.using_blobs()?;
    let mut todo = Vec::new();
    for r in tx
        .open_table(INODES)
        .map_err(dberr)?
        .iter()
        .map_err(dberr)?
    {
        let (k, v) = r.map_err(dberr)?;
        if let Some(i) = Inode::decode(v.value()).filter(|i| i.size <= crate::body::MAX as u64)
            && let Data::Blob(h) = i.data
        {
            todo.push((k.value(), h));
        }
    }
    drop(tx);
    say(todo.len());
    // a copy: running containers have the layer open
    let tmp = store.tmp_path("layer");
    std::fs::copy(db, &tmp)?;
    let r = Layer::open_rw(&tmp, None).and_then(|new| {
        new.write(|w| {
            std::thread::scope(|s| {
                let (tx, rx) = std::sync::mpsc::sync_channel(64);
                for part in todo.chunks(todo.len().div_ceil(WRITERS).max(1)) {
                    let tx = tx.clone();
                    s.spawn(move || {
                        let read =
                            |(ino, h): &(u64, Sha256)| (*ino, std::fs::read(store.blob_path(h)));
                        part.iter().map(read).all(|r| tx.send(r).is_ok())
                    });
                }
                drop(tx);
                rx.into_iter()
                    .try_for_each(|(ino, b)| w.keep_small(ino, &b?))
            })
        })
    });
    drop(old);
    r.and_then(|()| std::fs::rename(&tmp, db))
        .inspect_err(|_| drop(std::fs::remove_file(&tmp)))
}

/// Files up to this size are written by helper threads: making a file takes longer than
/// everything else that is done for a small one.
const SMALL: u64 = 1 << 20;
const WRITERS: usize = 6;

fn extract_into(store: &Store, stream: impl Read, w: &mut Writer) -> io::Result<ExtractStats> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<(Sha256, Vec<u8>)>(64);
    // owned by the threads, so that `tx` fails when all have ended with an error
    let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
    std::thread::scope(|s| {
        let threads: Vec<_> = (0..WRITERS)
            .map(|_| {
                let rx = rx.clone();
                s.spawn(move || -> io::Result<()> {
                    loop {
                        let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                        let Ok((h, data)) = next else { return Ok(()) };
                        store.put_hashed(&h, &data)?;
                    }
                })
            })
            .collect();
        drop(rx);
        let r = extract_entries(store, stream, w, &tx);
        drop(tx);
        for t in threads {
            t.join().expect("a blob writer does not panic")?;
        }
        r
    })
}

fn extract_entries(
    store: &Store,
    stream: impl Read,
    w: &mut Writer,
    small: &std::sync::mpsc::SyncSender<(Sha256, Vec<u8>)>,
) -> io::Result<ExtractStats> {
    let mut st = ExtractStats::default();
    let mut ar = tar::Archive::new(stream);
    for ent in ar.entries()? {
        let mut ent = ent?;
        st.entries += 1;
        let path = ent.path_bytes().into_owned();
        let comps = split_path(&path)?;
        let hdr = ent.header().clone();
        let et = hdr.entry_type();
        let mut node = Inode {
            uid: hdr.uid().unwrap_or(0) as u32,
            gid: hdr.gid().unwrap_or(0) as u32,
            mtime: hdr.mtime().unwrap_or(0) as i64,
            nlink: 1,
            ..Default::default()
        };
        if let Some(exts) = ent.pax_extensions()? {
            for ext in exts {
                let ext = ext?;
                let (k, v) = (ext.key_bytes(), ext.value_bytes());
                let num = || {
                    std::str::from_utf8(v)
                        .ok()
                        .and_then(|s| s.parse::<u32>().ok())
                };
                if let Some(x) = k.strip_prefix(b"SCHILY.xattr.") {
                    node.xattrs.push((x.to_vec(), v.to_vec()));
                } else if k == b"uid" {
                    node.uid = num().unwrap_or(node.uid);
                } else if k == b"gid" {
                    node.gid = num().unwrap_or(node.gid);
                } else if k == b"mtime" {
                    let s = String::from_utf8_lossy(v);
                    let (sec, frac) = s.split_once('.').unwrap_or((&s, ""));
                    node.mtime = sec.parse().unwrap_or(node.mtime);
                    let f9: String = frac.chars().chain(std::iter::repeat('0')).take(9).collect();
                    node.mtime_nsec = f9.parse().unwrap_or(0);
                }
            }
        }
        (node.atime, node.atime_nsec) = (node.mtime, node.mtime_nsec);
        (node.ctime, node.ctime_nsec) = (node.mtime, node.mtime_nsec);
        let perm = hdr.mode().unwrap_or(0o644) & 0o7777;
        let Some((name, dirs)) = comps.split_last() else {
            // "./" itself: root directory metadata
            if et.is_dir() {
                let mut root = w.inode(ROOT_INO)?.unwrap_or_else(|| Inode::dir(0o755));
                (root.mode, root.uid, root.gid, root.mtime) =
                    (S_IFDIR | perm, node.uid, node.gid, node.mtime);
                w.put_inode(ROOT_INO, &root)?;
            }
            continue;
        };
        let parent = mkdir_p(w, dirs)?;
        if *name == b".wh..wh..opq" {
            let mut p = w.inode(parent)?.unwrap_or_else(|| Inode::dir(0o755));
            p.opaque = true;
            w.put_inode(parent, &p)?;
            st.whiteouts += 1;
            continue;
        }
        if let Some(target) = name.strip_prefix(b".wh.") {
            // An entry of the same name in this layer wins over the tombstone.
            if w.lookup(parent, target)?.is_none() {
                w.set_dirent(parent, target, WHITEOUT)?;
            }
            st.whiteouts += 1;
            continue;
        }
        let existing = w.lookup(parent, name)?.filter(|&i| i != WHITEOUT);
        let mut bytes = Vec::new();
        use tar::EntryType as E;
        match et {
            E::Directory => {
                node.mode = S_IFDIR | perm;
                node.nlink = 2;
                if let Some(i) = existing
                    && let Some(old) = w.inode(i)?
                    && old.is_dir()
                {
                    node.opaque = old.opaque;
                    w.put_inode(i, &node)?;
                    continue;
                }
            }
            E::Regular | E::Continuous => {
                node.mode = S_IFREG | perm;
                node.size = hdr.size()?;
                if node.size > 0 {
                    let (h, n) = if node.size <= SMALL {
                        let mut data = Vec::with_capacity(node.size as usize);
                        ent.read_to_end(&mut data)?;
                        let (h, n) = (crate::store::sha256_bytes(&data), data.len() as u64);
                        if data.len() <= crate::body::MAX {
                            bytes.clone_from(&data);
                        }
                        small.send((h, data)).map_err(io::Error::other)?;
                        (h, n)
                    } else {
                        store.put_blob(&mut ent)?
                    };
                    node.data = Data::Blob(h);
                    node.size = n;
                    st.bytes += n;
                }
            }
            E::Symlink => {
                let t = ent
                    .link_name_bytes()
                    .map(|c| c.into_owned())
                    .unwrap_or_default();
                node.mode = S_IFLNK | 0o777;
                node.size = t.len() as u64;
                node.data = Data::Inline(t);
            }
            E::Link => {
                let t = ent
                    .link_name_bytes()
                    .map(|c| c.into_owned())
                    .unwrap_or_default();
                let target = walk(w, &split_path(&t)?)?;
                match target.map(|i| (i, w.inode(i))) {
                    Some((i, Ok(Some(mut n)))) if !n.is_dir() => {
                        n.nlink += 1;
                        w.put_inode(i, &n)?;
                        w.set_dirent(parent, name, i)?;
                    }
                    // Not in this layer. Which layers are below is only known at mount
                    // time: keep the path, the overlay looks it up (`below`).
                    None => {
                        let node = Inode {
                            mode: S_IFREG,
                            nlink: 1,
                            data: Data::Inline(split_path(&t)?.join(&b'/')),
                            ..Default::default()
                        };
                        let ino = w.alloc_ino()?;
                        w.put_inode(ino, &node)?;
                        w.set_dirent(parent, name, ino)?;
                    }
                    _ => st.skipped.push(format!(
                        "hardlink {} -> {}",
                        String::from_utf8_lossy(&path),
                        String::from_utf8_lossy(&t)
                    )),
                }
                continue;
            }
            E::Char | E::Block | E::Fifo => {
                node.mode = perm
                    | match et {
                        E::Char => S_IFCHR,
                        E::Block => S_IFBLK,
                        _ => S_IFIFO,
                    };
                node.rdev = makedev(
                    hdr.device_major()?.unwrap_or(0) as u64,
                    hdr.device_minor()?.unwrap_or(0) as u64,
                );
            }
            _ => {
                st.skipped
                    .push(format!("{:?} {}", et, String::from_utf8_lossy(&path)));
                continue;
            }
        }
        let ino = w.alloc_ino()?;
        w.put_inode(ino, &node)?;
        w.keep_small(ino, &bytes)?;
        w.set_dirent(parent, name, ino)?;
    }
    Ok(st)
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn a_cached_answer_ends_with_the_next_commit_of_anyone() {
        let d = std::env::temp_dir().join(format!("wl-cache-{}", std::process::id()));
        let open = || Layer::open_upper(&d.join("u.redb"), Some(d.join("u")), true).unwrap();
        let (a, b) = (open(), open());
        let put = |l: &Layer, name: &[u8], mode| {
            let make = |w: &mut Writer| {
                let ino = w.alloc_ino()?;
                w.put_inode(ino, &Inode::dir(mode))?;
                w.set_dirent(ROOT_INO, name, ino)
            };
            l.write(make).unwrap();
        };
        let mode = |l: &Layer, name| {
            let found = l.lookup_inode(ROOT_INO, name).unwrap();
            found.map(|(_, i)| i.unwrap().mode & 0o777)
        };
        for i in 0..50 {
            assert_eq!(mode(&b, b"x"), (i > 0).then_some(0o700 + i - 1), "cached");
            put(&a, b"x", 0o700 + i);
            assert_eq!(mode(&b, b"x"), Some(0o700 + i));
            assert_eq!(b.lookup(ROOT_INO, b"y").unwrap(), None);
        }
        // a commit of our own leaves the rest known, and says what it changed
        put(&a, b"own", 0o755);
        assert_eq!(mode(&a, b"x"), Some(0o700 + 49));
        put(&a, b"own", 0o750);
        let n = a.gate.as_ref().unwrap().commits().load(SeqCst);
        let c = a.cache.lock().unwrap();
        assert!(c.commits == n && c.dirents.contains_key(&(ROOT_INO, b"x".to_vec())));
        drop(c);
        assert_eq!(mode(&a, b"own"), Some(0o750));
        // a writer that fails changes nothing; one that is killed leaves an odd count
        let e = a.write(|_| Err::<(), _>(io::Error::other("no")));
        assert!(e.is_err() && mode(&b, b"x") == Some(0o700 + 49));
        let n = a.gate.as_ref().unwrap().commits();
        n.fetch_add(1, SeqCst);
        assert_eq!(mode(&b, b"x"), Some(0o700 + 49));
        assert_eq!(n.load(SeqCst) % 2, 0);
        n.fetch_add(1, SeqCst);
        put(&a, b"y", 0o711);
        assert_eq!((mode(&b, b"y"), n.load(SeqCst) % 2), (Some(0o711), 0));
        drop((a, b));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
