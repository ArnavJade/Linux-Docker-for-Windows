//! On-disk data root: content-addressed blobs, layer DBs, image records, containers.
//! Layout (default `%LOCALAPPDATA%\winlinux`, override with `WINLINUX_ROOT`):
//!   blobs/sha256/<xx>/<hex>   file payloads, deduplicated across all images
//!   layers/<hex>.redb          immutable per-layer POSIX metadata (keyed by layer digest)
//!   images/<name>.json         image record (manifest digest, config, layer list)
//!   containers/<id>/           upper.redb + upper/<ino_hex> writable layer
//!   plans/                     engine-cpu's syscall patch plans, by code hash
//!   tmp/                       staging for downloads / blob writes
//!   blobs.lock                 shared: blobs are being added or used; exclusive: gc.rs
use crate::inode::Sha256;
use sha2::{Digest, Sha256 as Hasher};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Store {
    pub root: PathBuf,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse_hex32(s: &str) -> Option<Sha256> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// How long `claim_container` waits for ERROR_SHARING_VIOLATION to end.
const CLAIM_WAIT: Duration = Duration::from_secs(2);

/// A container in use, until dropped (see `Store::claim_container`).
pub struct Claimed(#[allow(dead_code)] File, #[allow(dead_code)] File);

impl Store {
    pub fn open_default() -> io::Result<Store> {
        let root = match std::env::var_os("WINLINUX_ROOT") {
            Some(r) => PathBuf::from(r),
            None => PathBuf::from(
                std::env::var_os("LOCALAPPDATA")
                    .ok_or_else(|| io::Error::other("LOCALAPPDATA unset"))?,
            )
            .join("winlinux"),
        };
        Store::new(root)
    }

    pub fn new(root: impl Into<PathBuf>) -> io::Result<Store> {
        let root = root.into();
        if crate::sandbox::active() {
            return Ok(Store { root }); // the supervisor made it; we may not
        }
        for d in [
            "blobs/sha256",
            "layers",
            "images",
            "containers",
            "tmp",
            "plans",
        ] {
            fs::create_dir_all(root.join(d))?;
        }
        Ok(Store { root })
    }

    pub fn blob_path(&self, h: &Sha256) -> PathBuf {
        let x = hex(h);
        self.root.join("blobs/sha256").join(&x[..2]).join(x)
    }

    pub fn layer_db_path(&self, digest_hex: &str) -> PathBuf {
        self.root.join("layers").join(format!("{digest_hex}.redb"))
    }

    pub fn image_record_path(&self, name: &str) -> PathBuf {
        let safe: String = name
            .chars()
            .map(|c| {
                // '#' marks the platform: `alpine:3.20#arm64`
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '#') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.root.join("images").join(format!("{safe}.json"))
    }

    pub fn container_dir(&self, id: &str) -> PathBuf {
        self.root.join("containers").join(id)
    }

    /// Creates container `id`'s directory and marks it in use until the returned
    /// file is dropped (`owner.lock`, opened without sharing); `keep` also writes a
    /// `keep` marker. Drop the lock before deleting the directory.
    pub fn claim_container(&self, id: &str, keep: bool) -> io::Result<Claimed> {
        use std::os::windows::fs::OpenOptionsExt;
        let blobs = self.using_blobs()?;
        let dir = self.container_dir(id);
        fs::create_dir_all(&dir)?;
        if keep {
            // not `create`: what is there may be a link made by the container
            match File::create_new(dir.join("keep")) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
        }
        // Another program (a virus scanner, say) may look at a new file for a moment; a container
        // that runs keeps it.
        let begin = Instant::now();
        let owner = loop {
            let r = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(dir.join("owner.lock"));
            match r {
                Err(e) if e.raw_os_error() == Some(32) && begin.elapsed() < CLAIM_WAIT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                r => break r?,
            }
        };
        if begin.elapsed() > Duration::from_millis(10)
            && std::env::var_os("WINLINUX_WARN").is_some()
        {
            let ms = begin.elapsed().as_millis();
            eprintln!("winlinux: owner.lock of {id} could be had after {ms} ms");
        }
        Ok(Claimed(owner, blobs))
    }

    fn blobs_lock(&self) -> io::Result<File> {
        let mut o = File::options();
        let p = self.root.join("blobs.lock");
        o.read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(p)
    }

    /// Keeps `gc::collect_blobs` away while the returned file is open: for whoever adds
    /// blobs, until a layer in `layers/` refers to them, and for running containers.
    pub fn using_blobs(&self) -> io::Result<File> {
        let f = self.blobs_lock()?;
        f.lock_shared()?;
        Ok(f)
    }

    /// The opposite of `using_blobs`; None if anybody holds that.
    pub fn blobs_alone(&self) -> io::Result<Option<File>> {
        let f = self.blobs_lock()?;
        match f.try_lock() {
            Ok(()) => Ok(Some(f)),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(e),
        }
    }

    /// Deletes container directories left behind by runs that died before their
    /// cleanup (killed, crashed): not kept, not `_`-named, not locked by a live run,
    /// and older than `min_age` (a run between create_dir and lock). Returns the count.
    pub fn sweep_containers(&self, min_age: Duration) -> usize {
        let Ok(rd) = fs::read_dir(self.root.join("containers")) else {
            return 0;
        };
        let mut n = 0;
        for e in rd.flatten() {
            let dir = e.path();
            let young = e
                .metadata()
                .and_then(|m| m.created())
                .map(|t| t.elapsed().map_or(true, |a| a < min_age))
                .unwrap_or(true);
            if young
                || e.file_name().to_string_lossy().starts_with('_')
                || dir.join("keep").exists()
            {
                continue;
            }
            // A live run holds owner.lock unshared: this open fails (sharing violation).
            let lock = dir.join("owner.lock");
            if lock.exists() && lock_held(&lock) {
                continue;
            }
            if fs::remove_dir_all(&dir).is_ok() {
                n += 1;
            }
        }
        n
    }

    /// Fresh unique path in tmp/ (not created).
    pub fn tmp_path(&self, tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        self.root
            .join("tmp")
            .join(format!("{tag}-{}-{t}-{n}", std::process::id()))
    }

    /// Streams `r` into the blob store; returns (sha256, size). Deduplicates.
    pub fn put_blob(&self, r: &mut impl Read) -> io::Result<(Sha256, u64)> {
        let tmp = self.tmp_path("blob");
        let mut f = File::create(&tmp)?;
        let (h, n) = copy_hashing(r, &mut f)?;
        drop(f);
        self.adopt(&tmp, &h)?;
        Ok((h, n))
    }

    /// `put_blob` for contents whose hash is known.
    pub fn put_hashed(&self, h: &Sha256, data: &[u8]) -> io::Result<()> {
        if self.blob_path(h).exists() {
            return Ok(());
        }
        let tmp = self.tmp_path("blob");
        fs::write(&tmp, data)?;
        self.adopt(&tmp, h)
    }

    /// Makes the file `tmp` the blob `h`.
    fn adopt(&self, tmp: &Path, h: &Sha256) -> io::Result<()> {
        let dst = self.blob_path(h);
        if dst.exists() {
            fs::remove_file(tmp)?;
        } else {
            fs::create_dir_all(dst.parent().unwrap())?;
            if let Err(e) = fs::rename(tmp, &dst) {
                let _ = fs::remove_file(tmp);
                if !dst.exists() {
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

/// Copies all of `r` into `w`, returning (sha256, byte count).
pub fn copy_hashing(r: &mut impl Read, w: &mut impl Write) -> io::Result<(Sha256, u64)> {
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut n = 0u64;
    loop {
        let k = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..k]);
        w.write_all(&buf[..k])?;
        n += k as u64;
    }
    Ok((hasher.finalize().into(), n))
}

pub fn sha256_bytes(b: &[u8]) -> Sha256 {
    Hasher::digest(b).into()
}

pub fn exists(p: &Path) -> bool {
    p.try_exists().unwrap_or(false)
}

pub(crate) fn lock_held(lock: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .share_mode(0)
        .open(lock)
        .is_err()
}
