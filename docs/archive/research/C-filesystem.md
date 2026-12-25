# C — Filesystem / VFS: audit + research (ISSUES.md C1–C17)

Written 2026-12-19. Read-only audit (no repo file other than this one was touched; nothing built or run).
Line numbers: `engine-vfs/*` and `fork.rs` are exact; `sys.rs` and `vfs.rs` are being edited by parallel workers
(locks, fsync) — the numbers are from the working tree when read, grep the function name if they drifted.

**State of the tree when read.** A parallel worker is already implementing C2 (`engine-syscalls/src/locks.rs`,
fcntl/OFD/flock, staged but uncommitted) and a first cut of C9 (fsync/fdatasync via `File::sync_*`). Sections
2-C2 and 2-C9 therefore *review* that work instead of designing it from scratch.

Severity: P0 corrupts data or breaks common images, P1 breaks a class of programs, P2 rare, P3 cosmetic/perf.

---------------------------------------------------------------------------------------------------------

## 1. Audit findings (C-G*)

Format: **ID sev — where.** Linux does / we do / what breaks / fix.

### 1.1 Atomicity and multi-process races (the redb gate makes each *transaction* safe, but compound operations span several)

**C-G1 P0 — `overlay.rs:353-374 Overlay::create`, `sys.rs openat` (O_CREAT|O_EXCL), `mkdir`, `symlink`, `mknod`.**
Linux: `open(O_CREAT|O_EXCL)`, `mkdir`, `symlink` are atomic test-and-create; exactly one of N racing callers wins, the rest get EEXIST.
Ours: `create()` does `lookup(...).is_some() → EEXIST` *outside* the write transaction, then `copy_up(parent)` (another transaction), then
the insert transaction, which does a blind `set_dirent`. Two processes can both pass the check; the second `set_dirent` replaces the first
dirent, orphaning the first file's inode and its upper data file (its fd keeps writing to a file nobody can find). For `mkdir` the loser's
directory (and anything already created inside it) disappears.
Breaks: `mkdir`-as-lock (autoconf, npm/yarn cache locks, `proper-lockfile`), git `*.lock` files (O_EXCL), `make -j` with `mkdir -p` of the
same dir, pip/apt temp-name creation, `mktemp` collisions, postgres `postmaster.pid` (O_EXCL).
Fix: do the existence check *inside* the write transaction against the upper table (`Writer::lookup(parent_ino,name)`) and against the (immutable)
lower layers; return EEXIST from inside the closure. Copy-up of the parent happens first (idempotent, see C-G2). See §2-(i) "single-transaction rule".

**C-G2 P0 — `overlay.rs:301-337 Overlay::copy_up`.**
Linux: copy-up is serialized by the inode lock; all openers end up on the same upper inode.
Ours: (a) race: both processes see `n.layer != 0`, both allocate a new inode and copy the data, the second `set_dirent(upper_parent, c, ino)` wins;
the first process's fd refers to an orphaned upper file → its writes are silently lost. (b) the whole data copy (`std::fs::copy`) runs *inside* the
write closure, i.e. while holding the cross-process gate mutex (gate.rs): copying a 300 MB lower file stalls every VFS metadata operation of every
process of the container (they all take the same named mutex in `Layer::lookup/inode/list`). (c) every metadata-only copy-up (`chmod`, `chown`,
`utimensat`, `rename`, `link`, `setxattr`) copies the *data* too (`chown -R` over `/usr` ⇒ gigabytes). (d) hardlinks: each name copies up separately
and `nlink` is forced to 1 (same as overlayfs without `index`, acceptable, see C6).
Fix (designed in §2-(i)): re-check inside the transaction; allocate the inode number in a tiny transaction, copy *outside* any transaction to
`upper/<ino>.tmp`, publish in a second transaction that re-checks the dirent (loser deletes its copy and adopts the winner's inode); and for
non-write copy-ups store `Data::Blob(h)` in the upper inode (blobs are content-addressed and immutable ⇒ "metacopy for free", no data copy at all);
copy data only on the first write-open/truncate (`open_node`'s `write && node.layer != 0` becomes `write && data != Data::Upper`).

**C-G3 P0/P1 — `overlay.rs:427-480 Overlay::rename`.**
Linux: rename(2) is atomic; a concurrent reader sees old or new name, and when the destination exists it is replaced atomically.
Ours: when the destination exists it first calls `self.remove(dp, dn)` (its own transaction, plus whiteout creation), then three separate `copy_up`
transactions, then the final move transaction. Between them the destination name does not exist and a crash leaves it deleted. The
write-temp-then-rename idiom is how dpkg (`.dpkg-new`→file), apk (`/lib/apk/db/installed`), ldconfig, git (refs, index, config), sqlite journals,
editors and pip/npm replace files; a concurrent reader (another process opening the same path) gets ENOENT.
Also: `rename(a, b)` where both names are hard links to the same inode must be a successful no-op (we delete the destination link and move the
source: the source name vanishes); `RENAME_EXCHANGE` (2) and `RENAME_WHITEOUT` (4) → EINVAL (acceptable, P3); `sys.rs rename` does not touch the
mtime/ctime of the two parent directories (C-G13).
Fix: copy-ups first (idempotent), then ONE transaction that re-validates source and destination, removes/decrements the destination, writes the
whiteout for the source, sets opaque if needed, and moves the dirent. Detect `src.ino == dst.ino` → return Ok.

**C-G4 P0 — `vfs.rs OpenFile::write` (`Host` arm, O_APPEND).**
Linux: O_APPEND writes are atomic "seek to EOF + write" (and `pwrite` on an O_APPEND fd appends, ignoring the offset).
Ours: `file.metadata().len()` then `seek_write(buf, at)` under the per-description `pos` mutex. The mutex is shared across fork (fpos.rs) but
*not* between two independent `open()`s of the same log file. Two writers (nginx workers writing `access.log`, postgres log, `dpkg.log`,
`>>` from two shells, any logger) read the same length and overwrite each other ⇒ lost/garbled lines. `pwrite` with O_APPEND uses the caller's
offset (Linux ignores it).
Fix: for O_APPEND descriptors use WriteFile/NtWriteFile with the "write to end of file" offset (`OVERLAPPED.Offset = OffsetHigh = 0xFFFFFFFF`, or
NtWriteFile `ByteOffset = FILE_WRITE_TO_END_OF_FILE (-1)`), which NTFS executes atomically under the file's resource. Since `O_APPEND` can be toggled
with `F_SETFL`, check the flag per call (already done) and ignore the `off` argument when set. 10 lines.

**C-G5 P1 — `fork.rs:196-203 decode_file (reopen)` and `encode_file` (`Host|Empty` arm, :91).**
Linux: a forked child / SCM_RIGHTS receiver shares the *open file description* (same inode even if unlinked or renamed).
Ours: the description is serialized as its **path** and re-opened by path in the child (`reopen(path)`), with `O_CREAT|O_EXCL|O_TRUNC` stripped.
Consequences: (1) an fd to an unlinked file — `memfd_create` (sys.rs 319: created then unlinked at once!), `mkstemp+unlink`, postgres/sqlite temp
files, a deleted log kept open by the parent — is **dropped** in the child (`Target::OvMissing → None`) → EBADF; (2) a file renamed after open (log
rotation `mv app.log app.log.1` with children inheriting) re-opens the *new* file at the old path; (3) an fd opened O_WRONLY on a lower file triggers
copy-up in the child; (4) every fork re-resolves every file fd through redb (cost; with 13 processes in the Go build this is ~100s of lookups).
Fix: duplicate the host handle into the child like pipes already do (`put_h`/`DuplicateHandle`) and serialize the *object identity*
(`layer==0`: upper `ino`; else `(layer, ino)`), not the path; keep `comps` only for /proc/self/fd display. ~60 lines in fork.rs/vfs.rs.

**C-G6 P1 — timestamps (`vfs.rs stat_node`, `Inode`, `sys.rs set_times`) — this is C5.**
Linux: write ⇒ mtime+ctime; truncate ⇒ mtime+ctime; chmod/chown/link/rename-source/unlink-target ⇒ ctime; create/unlink/rename/link/symlink in a
directory ⇒ that directory's mtime+ctime; read ⇒ atime (relatime).
Ours: `stat_node` reports `atime = ctime = mtime = inode.mtime` (seconds precision for newly created files: `now_secs()`); the inode record is
never updated by `write`, `ftruncate`, `unlink`, `mkdir`, `rename`. Directory mtimes never change after creation.
Breaks: `make` (output newer than input; with equal-second mtimes `make` considers equal ⇒ stale), Python `__pycache__` (a `.pyc` records the
source mtime; an in-place rewrite of a module keeps the old mtime ⇒ **stale bytecode is used**), `importlib`'s `FileFinder` caches a directory listing
keyed on the directory's mtime ⇒ a module installed after the first import in a running interpreter is not found; Django/Flask/gunicorn
StatReloader, watchdog `PollingObserver`, webpack polling, `tail -F`, `logrotate`, `find -newer/-mmin`, rsync quick-check (size+mtime), git's
racy-index handling, `ls -lt`, tmpwatch/`tmpreaper`, `apt` cache freshness checks.
Fix: see §2-(f): mtime/ctime/atime of upper regular files come from NTFS (`GetFileInformationByHandleEx(FileBasicInfo)`: 100 ns, updated by the
kernel on every write); directory/special-inode times are written into the inode record inside the *same* transaction as the mutation; add
`ctime/atime/btime` fields (encoding v2).

**C-G7 P1 — `overlay.rs:58-60 Node::st_ino` = `(layer<<48) ^ ino`.**
Linux overlayfs keeps `st_ino` stable across copy-up for directories always and for files with `xino`/`index`; many programs and our own new code
use (dev,ino) as an identity.
Ours: the first write to a lower file moves it from layer N to layer 0 ⇒ `st_ino` changes while the file is open and in use. Affected: the new
`locks.rs` (key = `node.st_ino()`, documented as "stable for upper and lower files" — it is **not**: a lock taken on a lower-layer file by process A
and a lock taken by process B after B's open triggered copy-up use different keys ⇒ both succeed), the planned inotify keys, `sqlite`
(`fileHasMoved`: compares `stat(path).st_ino` with the one captured at open ⇒ `SQLITE_READONLY_DBMOVED` when another process copied the file up),
GNU `rm -rf`/`du`/`find` loop detection (a directory copied up between `fstat` of its fd and the post-removal check), `tar`/`rsync -H` hard-link
tables, `cp -a` same-file detection (`cp a a` check), `ldconfig`/`ldd` caches keyed by inode.
Fix: persist an **origin id**: when copy-up creates an upper inode it records `origin = lower.st_ino()` in the new inode record (encoding v2);
`Node::st_ino()` returns `origin` if set, else `(0<<48)^ino`. No extra table, deterministic, survives restarts (the layer *index* is stable for a given
image). Directories get the same treatment (their copy-up already exists). Do this **before** locks/inotify ship.

**C-G8 P2 — `sys.rs fstat_file` (:144): fstat uses the open-time `Node` snapshot.**
`stat_node(node)` reads mode/uid/gid/nlink/times from the `Inode` captured at `open`; only the size is refreshed. After `fchmod(fd)`, `fchown(fd)`,
`futimens(fd)` from another fd or process, `fstat(fd)` shows the old values; after `unlink(path)` of the open file `st_nlink` stays 1 (sqlite and
`git` use `fstat().st_nlink == 0` to detect "unlinked database/lock file"; `tail -F`/`less` use it too).
Fix: for `Data::Upper`/layer-0 nodes re-read the inode record by `ino` (one gated read); if the record is gone, report the snapshot with `nlink = 0`.
Needs the unlink path to keep a tombstone or to let `fstat` fall back to the snapshot (design in §2-(h)).

**C-G9 P2 — `sys.rs fchmod/fchown/futimens/fd_comps (:227)`, `FileKind::{Host,Empty,Dir}.comps`.**
fd-based metadata calls and `*at(dirfd, …)` resolve through the **path** stored at open time. After `rename` of the file or any ancestor, or after
`unlink`, `fchmod(fd)` returns ENOENT or modifies a *different* object now living at the old path. `openat(dirfd, "x")` after the directory behind `dirfd`
was renamed/removed resolves against the old path; `getcwd()` after the cwd was removed returns the stale path instead of ENOENT; `fchdir` same.
Common real-world: `mkstemp()+unlink()+fchmod`, `mv dir dir.old` while a daemon holds `dirfd`.
Fix: operate by object identity — upper files: `Overlay::set_meta_ino(ino, f)`; lower-only (read-only opened) files: copy-up by path is acceptable
(rare). For directories keep the `Node` (merged `dirs` list) in the fd and resolve `*at` relative to it, not to `comps`.

**C-G10 P2 — `overlay.rs:506-514 Overlay::set_meta`: lost updates.**
`copy_up` returns a node, the closure is applied to a **clone taken before the transaction**, and the whole record is written back. Two processes doing
`chown` and `chmod`/`utimensat` on the same file concurrently (tar -x with `-p` in parallel, `cp -a` + a daemon touching the file) overwrite each other's
field. (`Overlay::link` correctly re-reads inside the transaction.)
Fix: read the record inside the write closure, apply `f`, write; return the new node.

**C-G11 P2 — `sys.rs openat`: O_PATH / O_NOFOLLOW on symlinks, O_CREAT on directories.**
`O_PATH` (0o10000000) is never inspected: it opens a normal file. `O_PATH|O_NOFOLLOW` on a symlink returns **ELOOP** (`node.inode.is_symlink()`), but glibc ≥ 2.32
and musl implement `fchmodat(…, AT_SYMLINK_NOFOLLOW)`, `fstatat`-via-fd, `readlinkat(fd,"")`, `linkat(AT_EMPTY_PATH)` with exactly that open; coreutils
(`cp -a`, `chmod -h`, `install`), systemd-tmpfiles, `tar` use them. `O_CREAT` on an existing *directory* must be EISDIR (we open it); `O_CREAT|O_DIRECTORY` EINVAL;
`O_DIRECTORY|O_CREAT` irrelevant. `AT_EMPTY_PATH` handling in `stat_at` is fine, in `ov_comps` it works only through `comps` (C-G9).
Fix: `FileKind::PathOnly{node,comps}` for O_PATH (no read/write, valid for fstat/`*at` base/`/proc/self/fd` reopen); symlink nodes allowed.

**C-G12 P2 — `vfs.rs open_node`: character/block special inodes all open as `/dev/null`.**
`(S_IFCHR, _) => FileKind::Dev(Dev::Null)` ignores `rdev`. An image that ships `mknod /dev/zero c 1 5` in a layer gets null semantics. With C8 (mknod of the allowed
devices) this must dispatch on `rdev`: (1,3) null, (1,5) zero, (1,7) full, (1,8)/(1,9) random, (5,0) tty, (5,2) ptmx; others → ENXIO (Docker's device cgroup denies them anyway).

**C-G13 P2 — directory bookkeeping: `st_nlink`, `.`/`..` inodes, mtime.**
`Inode::dir()` has `nlink = 2` forever (mkdir/rmdir never adjust the parent). overlayfs reports **1** for merged directories precisely so that programs do not trust the
count; GNU find/fts "leaf optimisation" assumes `nlink == 2` ⇒ "no subdirectories" when `d_type` is unavailable. getdents reports `.` and `..` with d_ino = 1 for
every directory (`vfs.rs dir_entries`), so `..`/`.` identity checks (busybox `pwd -P`, `find -samefile`, `realpath` fallbacks) fail. Fix: report dir `st_nlink = 1` (merged/lower) and
use the real child count for pure-upper dirs only if cheap; give `.`/`..` the real `st_ino` of the directory/parent.

**C-G14 P1 — durability/perf: `layer.rs:127-143 Layer::write` uses redb's default `Durability::Immediate`.**
Every `create`, `unlink`, `chmod`, `rename` is a durable commit (redb 2-phase commit = at least one `FlushFileBuffers` on the DB file; on NTFS ~1–10 ms).
`tar -x`, `npm install`, `apt-get install` do 10⁴–10⁵ such operations ⇒ minutes. Linux page-cache semantics are *not* durable until fsync, so `Durability::None` is
correct for metadata ops; durability is reintroduced by `fsync`/`fdatasync`/`syncfs` (see §2-(e)). The redb 5.0.1 changelog notes "Improve performance of `Durability::None` commits".
(Unmeasured here — measure before/after with `tests/fixtures` tar-extract of ~5 000 files.)

**C-G15 P1 — `Layer::lookup/inode/list` + `Overlay::readdir`: per-component read transactions under a cross-process mutex.**
Every path component of every syscall costs, for the upper layer, `WaitForSingleObject(gate)` + `begin_read` + `open_table` + `get`; `readdir` then calls `lookup()` once **per entry**
(each again one transaction per layer) just to fetch the child inode. HANDOFF D33 measured `find /usr` +5–8% only because `find` is single-process; with the 13-process Go build the gate serializes
all of them. Fix: resolve a whole path inside one read transaction per layer (`Layer::walk(parent, &[names])`), and have `list()` return `(name, ino)` plus a batch `inodes(&[ino])` using a single transaction.

**C-G16 P3 — `win_errno` (overlay.rs:30-40) maps almost everything to EIO/EACCES.**
Missing: 32 sharing violation → ETXTBSY/EBUSY (currently EACCES), 33 lock violation → EAGAIN/EBUSY, 19 write-protect → EROFS, 39/112 → ENOSPC (39 missing), 87 invalid parameter → EINVAL
(currently EIO), 123/161/206 invalid name/path → ENOENT/ENAMETOOLONG, 267 → ENOTDIR, 1224 `ERROR_USER_MAPPED_FILE` (truncate/delete of a mapped file) → EPERM/EBUSY, 1117/21 → EIO, 4 →
EMFILE, 8 → ENOMEM, 1314 privilege → EPERM, 1920 → ELOOP/EACCES. Also `K::InvalidInput` falls to the raw-code path. Add the table once; many "EIO" reports in tests come from here.

**C-G17 P3 — `drop_link` (overlay.rs:403-423): host-file delete errors ignored, flat upper directory.**
`let _ = std::fs::remove_file(...)`: if a view of the file is mapped (shared mmap via `shm::file_section`; NTFS answers `STATUS_CANNOT_DELETE`) or an AV scanner holds a handle without FILE_SHARE_DELETE, the bytes
are leaked until the container is removed — no correctness issue (inode numbers are never reused) but unbounded disk growth in long-running containers. Record such inodes in `meta` and retry at next
open/teardown. Separately, all upper files live in **one** directory named `<ino:016x>`; NTFS generates 8.3 short names for them unless disabled, and 16-digit hex names share their first 6 characters
(`000000`), the pathological case for 8.3 generation (Microsoft's guidance is to disable 8.3 names above ~300 000 files per directory). Shard (`upper/<ino & 0xff:02x>/<ino>`) and
put the high-entropy digits first, or create files with `FILE_FLAG`-less NT opens in a directory where 8.3 is disabled (`fsutil 8dot3name` is per volume/admin).

**C-G18 P3 — `statfs` (sys.rs 137|138), `faccessat`, `utimensat`, small stubs.**
`statfs` returns constants (16 M blocks free, f_type overlay): `df`, apt's free-space check and databases that look at `f_bavail` get fiction — use `GetDiskFreeSpaceExW` of the container dir
(`NtQueryVolumeInformationFile(FileFsFullSizeInformation)`), and `f_fsid`. `utimensat` sets only mtime (atime argument ignored); `touch /dev/null` → EPERM (virtual node). `faccessat` ignores
`R_OK/W_OK` and credentials (C1) and `AT_EACCESS`. `ftruncate` and `write` do not update mtime (C-G6). Sparse files: `seek_write` past EOF zero-fills (NTFS does extend lazily via valid-data-length
but the file is not sparse unless `FSCTL_SET_SPARSE`); `truncate -s 100G` allocates; `SEEK_DATA/SEEK_HOLE` are faked (`lseek`).

**C-G19 P3 — `O_SYNC/O_DSYNC/O_DIRECT/O_NOATIME` ignored; `chown`/write do not clear setuid; `chmod` doesn't clear S_ISGID.**
`open_node` never maps O_SYNC/O_DSYNC to `FILE_FLAG_WRITE_THROUGH` (postgres `wal_sync_method=open_datasync` → silently non-durable). Linux clears S_ISUID/S_ISGID (and
`security.capability`) on `chown` of a non-directory (also for root: `chown_common` sets `ATTR_KILL_SUID|SGID|PRIV`) and on a write by an unprivileged user;
`chmod` by a non-owner-group member clears S_ISGID. Currently preserved. Harmless until C1 lands.

### 1.2 Existing known gaps confirmed by reading the code (C1–C17)
C1 (`lib.rs:76` "every process acts as root"; `access()` checks only an exec bit), C4, C7 (`Process::owner`, no setgid-dir inheritance), C8 (`sys.rs mknod`), C10 (`fcntl` 1033/1034),
C11 (Dir `pos` is process-local: `encode_file` Dir arm shares nothing), C12 (`fallocate` modes ≠0,1), C13 (`root()` uses the *upper* root inode `Inode::dir(0o755)` created in `open_rw`, never the image's),
C14 (chroot/mount ENOSYS), C15 (`is_mount` is only evaluated *after* a successful lookup of the component: an image without `/proc`, `/sys` or `/dev` (distroless/scratch) gets ENOENT),
C16/C17 (see §2). C6: `layer.rs:400-407` skips tar hardlink entries whose target is in a lower layer — the *name disappears from the image* (the entry is only logged in `ExtractStats.skipped`).

---------------------------------------------------------------------------------------------------------

## 2. Per-issue designs

Conventions: **Linux** = semantics; **Needed by** = images/programs; **Design** = files/functions/APIs; **Pitfalls**; **Size**; **Prio**.

### (i) First, the foundation: store model and the "single-transaction rule" (answers C16 and the store comparison)

**Why it comes first.** C-G1..G3, G10, G14, G15 all trace to the same root: `Overlay` composes several `Layer::write` calls. Everything below (locks keys, inotify, permissions, bind-mount
hooks) builds on a mutation API that is atomic and cheap.

**Rule.** Every public mutation (`create`, `remove`, `rename`, `link`, `set_meta`, `copy_up`) = (1) *pre-flight*: resolve + copy-up the parent chain (idempotent; no data copy: blob-ref metacopy),
(2) exactly **one** `Layer::write` closure that re-reads the entries it depends on from the `Writer` (upper) and consults lower layers (immutable, no gate needed) and either applies all of its effects or none.

```text
create_excl(parent, name, inode):
  up = copy_up_dirs(parent)                               // tx per missing dir, each re-checks "already there"
  write(|w| {
     if let Some(i) = w.lookup(up.ino, name)? && i != WHITEOUT { return Err(EEXIST) }
     if i == None && lower_has(parent, name) && inode.is_dir() { inode.opaque = true }   // lower is immutable: safe to read inside
     ino = w.alloc_ino(); if reg { File::create_new(upper_file(ino)) }                    // CREATE_NEW: also atomic on NTFS
     w.put_inode(ino, inode); w.set_dirent(up.ino, name, ino); w.touch_dir(up.ino, now)   // dir mtime/ctime
  })
rename(sp,sn,dp,dn):  pre-copy-up(src, sp, dp);
  write(|w| { re-read src/dst dirents; if src.ino==dst.ino → Ok; type checks (ENOTDIR/EISDIR/ENOTEMPTY via w.has_children)
              drop_link(dst) ; set whiteout for src if lower_has ; set opaque if needed ; move dirent ; touch both dirs ; touch src ctime })
```

**Compare the three store options (question (i)).**

| | A. redb per layer + cross-process gate (today) | B. metadata server (one process owns the DB; others RPC) | C. NTFS directory tree as upper + `$LX*` EAs (WSL1-style) |
|---|---|---|---|
| Atomic compound ops | yes, if rule above is applied (one txn under the gate) | yes (server is the serialization point) | partly: `CREATE_NEW` and `FileRenameInfoEx(REPLACE_IF_EXISTS|POSIX_SEMANTICS)` are atomic per op; compound (copy-up + whiteout) is not |
| Windows naming limits (`<>:"|?*\`, trailing dot/space, CON/NUL, 255 UTF-16, case, non-UTF-8 names) | none (names are DB keys; host files named by inode) | none | **all of them** need an escape scheme (U+F0xx mapping like Cygwin/SFU), per-dir case-sensitivity flag needs elevation and an empty directory |
| unlink/rename of open files | trivial (host file keyed by inode, POSIX-delete) | same | `FILE_RENAME_POSIX_SEMANTICS` only lets you *replace* a file with open handles; **renaming a directory fails while any file below it has an open handle** (Microsoft doc: "A directory cannot be renamed if it or any of its subdirectories contains a file that has open handles") ⇒ `mv dir`, npm/pip staging dirs break whenever another process has a file inside open |
| hardlinks, st_nlink/st_ino | in DB; own scheme | in DB | native NTFS hard links (≤1023/file) and FileId; nlink free |
| mtime/ctime/atime | need explicit maintenance | server stamps | **native, kernel-updated on every write** (mtime/ctime), 100 ns |
| FIFO/socket/device/symlink | inline in inode record | same | reparse points (LX tags) or magic files; symlink creation may need privilege |
| inotify | we must emit events (we own every write: easy) | server emits | `ReadDirectoryChangesExW` for free, but also reports our own internal temp files |
| Lookup cost | gate + redb txn per component (µs) | one pipe RTT (~20–50 µs) per op unless clients cache | one `NtCreateFile` per component, kernel dentry cache |
| Multi-process hazard | **F31**: unresolved redb hang (see below) | removes it (single process opens the DB) but the server is a SPOF: if it dies all processes lose the FS; needs lifecycle = container supervisor | none (NTFS is multi-process by design) |
| Effort | small (rule above) | large (RPC protocol, cache invalidation, supervisor) | very large + inherits Windows-semantic traps |

**Recommendation:** keep A (logical names + host files named by inode: it is the only option that sidesteps *every* Windows naming/rename/sharing restriction), apply the single-transaction rule, resolve F31
(below), and add **C only as the bind-mount backend** (where the data is already on NTFS by definition) — see (d). Revisit B only if, after F31 is fixed and path-walking is batched (C-G15), measured contention with
≥16 processes is still unacceptable. B's real long-term payoff would be shared dentry caches + a central place for locks/inotify/permissions — but locks (`locks.rs`) and the inotify bus (below) already use named shared sections.

**F31 / C16: where to look (new evidence from `redb-5.0.1/src/tree_store/page_store/file_backend/range_lock.rs`).**
redb's Windows backend implements `lock_range` with a **blocking `LockFileEx` on the very `std::fs::File` it uses for `ReadFile/WriteFile/FlushFileBuffers`**. `std::fs::File` is opened *synchronously*
(no `FILE_FLAG_OVERLAPPED`): the I/O manager serializes all requests on a synchronous file object with the file-object lock, *including a pending blocking `LockFileEx`*. Therefore a thread that blocks waiting for a
range held by another process pins the file object, and any other thread of the same process that needs to read/write/flush the database (for example the one finishing a commit and about to unlock) queues behind it
⇒ the unlock never happens ⇒ the "commit never returns" signature in HANDOFF F31. This is exactly the failure that `gate.rs` documents for its own `LockFileEx` attempt (F20), and the in-process stress test cannot show it
because two `Database` handles in one process are two file objects. The range-lock header comment in redb even mentions the overlapped case ("A handle opened for asynchronous I/O answers `ERROR_IO_PENDING`…").
**Experiment E1 (1 day, decisive):** implement `redb::StorageBackend` (`create_with_backend`) over *two* handles to the database file — handle 1 (sync, I/O) and handle 2 opened with `FILE_FLAG_OVERLAPPED` used only for
`lock_range/lock_shared_range/try_*/unlock_range` — and remove `Gate` from `Layer`. If the hang is gone (Go build ×20), delete the gate, which also removes the per-lookup mutex (C-G15). If not, keep the gate and escalate to
option B. Either way capture `scripts/stackscan.ps1` output of the hung process for the record.

**Size/Prio:** single-transaction rule + metacopy copy-up + E1: ~600 LOC changed in `overlay.rs/layer.rs`, 4–5 days. **P0, do first.**

---

### C1 — Permission enforcement (DAC) — P0 (correctness of "permission denied", prerequisite of C7/C14)

**Linux.** Access check per path component and per operation (`inode_permission` → `generic_permission`):
1. class: `fsuid == inode.uid` ⇒ owner bits; else `inode.gid ∈ {fsgid} ∪ supplementary groups` ⇒ group bits; else other. Exactly one class is used (owner can be denied while others are allowed).
2. If bits allow the request → OK. Else capability override: `CAP_DAC_OVERRIDE` overrides read and write always, and exec only if the file has at least one `x` bit (or is a directory); `CAP_DAC_READ_SEARCH`
   overrides read on files and read+search on directories.
3. Search (x) is needed on **every directory traversed**; create/unlink/rename need `w+x` on the parent directory; sticky (`S_ISVTX`) directories additionally require that the caller owns the file or the directory, or `CAP_FOWNER`.
4. `chmod`: owner or `CAP_FOWNER`; `chown`: changing uid needs `CAP_CHOWN`, changing gid to one of the caller's groups is allowed to the owner; `utimensat` with explicit times: owner/`CAP_FOWNER`, with NOW/NULL: write permission;
   `link` to a file needs ownership or read+write if `fs.protected_hardlinks` (Docker hosts: 1) ; `access(2)/faccessat` use the **real** uid/gid (and permitted caps) unless `AT_EACCESS`; `execve` needs `x` on the file
   (and at least one x bit even for root) and applies set-uid/set-gid on exec of such files (unless `nosuid`/NO_NEW_PRIVS).
5. Capabilities: on `execve` of a non-root process everything is dropped; `setuid(nonzero)` from root clears permitted+effective; set-uid-root binaries get the bounding set.
**Docker default set** (14): CHOWN, DAC_OVERRIDE, FSETID, FOWNER, MKNOD, NET_RAW, SETGID, SETUID, SETFCAP, SETPCAP, NET_BIND_SERVICE, SYS_CHROOT, KILL, AUDIT_WRITE (`0xa80425fb`, already in `capget`). Not granted: DAC_READ_SEARCH,
SYS_ADMIN, SYS_PTRACE, SYS_NICE, SYS_RESOURCE, SYS_TIME, NET_ADMIN… ⇒ root inside Docker *does* bypass rwx (DAC_OVERRIDE) and ownership (FOWNER, CHOWN), but cannot mount, ptrace others, change time.

**Needed by.** Images that drop privileges: postgres (`gosu postgres`; `initdb` refuses to run as root and enforces data-dir mode 0700/0750), nginx/apache workers (`user nginx`), redis/mongo/mysql entrypoints (`chown -R`,
`gosu`), sshd (`StrictModes` checks), `su`/`sudo`/`runuser`, `apt` (`_apt` sandbox user: apt tests with `access()`), pip `--user`, npm "EACCES" paths, systemd-tmpfiles, any test suite that asserts a failure
(`test -w`, `[ -r ]`, `touch: Permission denied`). Also *unprivileged user cannot read /root* style isolation inside a container.

**Design.**
- Credentials: `Cred` already has `uid[3]`, `gid[3]`, `groups` (tracked by `setuid`/`setgroups`). Add `cap: [u64;4]` = {effective, permitted, inheritable, bounding} + `fsuid/fsgid` (= euid/egid until `setfsuid` is implemented) + `no_new_privs`.
  Initialise from the container config (Docker default or `--cap-add/--cap-drop`, `--user`). Transition rules (`cap_bprm_set_creds`/`cap_task_fix_setuid`): implement the 5-line versions — root→non-root clears P/E; exec of non-root clears P/E
  unless ambient; exec of setuid-root sets P=E=bounding. `capget/capset` read/write them (today `capget` returns a constant).
- Hook point: `Overlay::resolve(cwd, path, follow, is_mount)` gets one more callback `perm: &dyn Fn(&Node, u32 /*MAY_EXEC*/) -> Res<()>` called with the directory node **before every `lookup(dir, c)`** (this *is* the
  traversal check, `Node` already carries `inode.mode/uid/gid`, no extra I/O). `Process::lookup` passes a closure capturing `&Cred`. Fast path: if the cred holds `CAP_DAC_OVERRIDE` return immediately (root in Docker) — zero cost for the common case.
- Operation checks in `Process` (`sys.rs`), not in `Overlay` (it stays credential-agnostic): a helper `fn may(&self, node:&Node, mask:u32) -> R<()>` implementing steps 1-2, called from: `openat` (mask from `flags`: O_RDONLY→R, O_WRONLY→W, O_RDWR→R|W, O_TRUNC→W; O_CREAT on a new file → W|X on the parent),
  `create/unlink/rmdir/rename/link/symlink/mkdir/mknod` (W|X on parent(s) + sticky rule), `chmod/chown/utimensat`, `truncate` (W), `execve` (X + regular file + at least one x bit), `chdir/fchdir` (X), `faccessat` (real ids; `AT_EACCESS` ⇒ effective), `getdents` (R on dir), `listxattr/getxattr` (R), `setxattr` (W; `security.*` needs CAP_SETFCAP; `trusted.*` needs SYS_ADMIN).
- Set-uid/gid on exec: the loader path (`lib.rs`/`fork.rs` exec) checks `mode & (S_ISUID|S_ISGID)` of the executed node ⇒ `cred.uid = [r, owner, owner]` (+ cap recompute). Needed for `su`, `sudo`, `ping`(setcap/setuid), `crontab`, `passwd`.
- `S_ISGID` directory inheritance and `S_ISGID` clearing: C7 below.
- Tests: fixture `perm.rs` (static musl): as root create 0600/0700/sticky layouts, `setuid(1000)`+`setgroups`, assert open/unlink/rename/chmod/chown/exec/access results; image gate: `su -s /bin/sh nobody -c 'cat /etc/shadow'` → denied, `nginx` workers still read their files, postgres `initdb` as `postgres`.
**Pitfalls.** (1) Files from image layers carry the *tar uid/gid*; with no user namespace (we have none) these are used as-is — correct and matches Docker without userns-remap. (2) `/proc`, `/dev` virtual nodes need modes + owners (`virt_stat`
returns 0/0, mode constant) — check them with the same `may()`; `/proc/<pid>` of other uids etc. is out of scope. (3) Bind mounts (C4) have synthesized owners; enforcement applies to the synthesized values. (4) Do not enforce for the *engine's own*
internal operations (`put_file`, resolv.conf, /etc/hosts creation: they use `Overlay` directly, so they are exempt by construction). (5) Keep a `WINLINUX_NO_DAC=1` escape hatch until the image gates pass.
**Size:** ~500 LOC (cred/caps 150, may() 80, hooks 150, exec set-uid 60, fixture 150). **Prio P1 after (i), (d)-bind-mounts.**

---

### C2 — POSIX advisory locks, OFD locks, flock — P0 (in progress in `locks.rs`; this section = design + review)

**Linux semantics (fcntl(2), flock(2)).**
- *POSIX record locks* (`F_SETLK/F_SETLKW/F_GETLK`, `struct flock{l_type,l_whence,l_start,l_len,l_pid}`): owned by **(process, inode)**; ranges merge when adjacent/overlapping same type of same owner and split when a sub-range is unlocked or changed;
  `l_len=0` = to EOF/infinity; negative `l_len` allowed; `F_GETLK` returns the first conflicting lock (with its `l_pid`) or `l_type=F_UNLCK`; shared (read) locks need the fd open for reading, exclusive (write) for writing (EBADF);
  **released when the process closes ANY fd referring to the file** (even one it never locked through), and at exit; **not inherited by `fork`**, preserved across `execve`; `F_SETLKW` blocks, is interruptible (EINTR) and the kernel detects deadlock cycles (EDEADLK, `posix_locks_deadlock`).
- *OFD locks* (`F_OFD_SETLK/SETLKW/GETLK` = 37/38/36 on x86-64): same lock space and same range semantics, but owned by the **open file description** (shared with `dup`, `fork`, SCM_RIGHTS), released when the last fd of the description closes; `l_pid` must be 0 (EINVAL), `F_OFD_GETLK` reports `l_pid = -1`; no deadlock detection.
- *flock(2)*: whole-file, owned by the description, separate lock space (never conflicts with fcntl locks on Linux ≥ 2.0 for local fs), `LOCK_NB`, conversion SH↔EX is not atomic (may drop and re-acquire; with `LOCK_NB` a failed upgrade keeps the old lock only on newer kernels), released at last close of the description or `LOCK_UN`.
- *Mandatory* locking: not applicable (Linux removed it in 5.15 and Docker doesn't mount `mand`).

**Needed by.** sqlite (rollback-journal: PENDING_BYTE `0x40000000`, RESERVED +1, SHARED range +2..+512, plus the `-shm` file locks in WAL mode and `F_UNLCK`-on-close semantics — the "release on ANY close" rule is why sqlite keeps fds open),
dpkg (`/var/lib/dpkg/lock{,-frontend}` via `fcntl F_SETLK`), apt (`/var/lib/apt/lists/lock`, `/var/cache/apt/archives/lock`), apk (`flock /lib/apk/db/lock`), rpm/dnf/yum (`/var/lib/rpm`), `flock(1)`/`lockf` in cron scripts, Python `fcntl.flock/lockf`
(`filelock`, pip's cache, pytest-xdist, supervisord), git (uses O_EXCL, not fcntl), `ldconfig`, BerkeleyDB/LMDB readers table, `mail` spools, postgres (uses `postmaster.pid` + shmem nattch, not fcntl). Today: all lock requests succeed ⇒ concurrent apt/dpkg/pip and **multi-process sqlite corrupts databases**.

**Why not `LockFileEx`.** Mandatory (blocks other handles' reads/writes), owned by the file *object* (handle) not the process, no merge/split (an unlock must match a previous lock range exactly), re-locking an owned range fails, no "release on any close", no F_GETLK. Fine for redb; wrong for POSIX.

**Design (Cygwin-derived; `winsup/cygwin/flock.cc`).** Cygwin keeps one NT directory object per inode (`flock-<dev>-<ino>`), a named mutant serializing it, and **one named NT event per lock** whose *name encodes the lock* (flags,type,start,end,owner,winpid,version);
conflicts are found by enumerating the directory, a lock is *stale if its event cannot be opened or is signalled*; blocking uses `WaitForMultipleObjects{lock event, holder process handle (POSIX), signal event, cancel}`;
`EDEADLK` is a deliberately cheap heuristic ("any of my lock events has another waiter"); `del_my_locks` runs on close/fork/exec; OFD/flock locks are tied to a description via an id and kept alive by a remote-thread trick.
For winlinux a **single shared table** is simpler and faster than per-lock kernel objects, because every process of a container is ours and already shares named sections (`fpos.rs`, `shm.rs`, `gate.rs`):
1. One pagefile-backed section `Local\winlinux-locks-<cid>` + one named mutex (abandoned-safe), fixed arrays `locks[]`, `holders[]` (description → live host pids), `waiters[]`. *(This is what `locks.rs` does — sizes NLOCK=1024/NHOLD=2048/NWAIT=256 ⇒ ENOLCK when full; make NLOCK ≥ 8192, a busy sqlite+apt box can exceed 1024 only with pathological fan-out, but cheap to raise.)*
2. `Lock{key=file identity, owner, start, end(excl, u64::MAX=∞), pid, kind∈{POSIX,OFD,FLOCK}, write}`. Conflict = same key, `kind` space (POSIX and OFD share a space, FLOCK separate), overlapping, ≥1 write, **different owner**. Apply = BSD `lf_setlock` case analysis (identical / contained / containing / overlap-left / overlap-right) with split into ≤2 pieces, then merge adjacent same-owner same-type.
3. Owner ids: POSIX = Linux pid (+winpid for liveness); OFD/FLOCK = a **description id** carried in the fork snapshot / SCM_RIGHTS blob (the existing `Pos::share()` handles are the model: a duplicated kernel object travels with the description). Liveness: POSIX owner alive ⇔ `OpenProcess(SYNCHRONIZE)` + wait(0) on `winpid` (store creation time to defeat PID reuse);
   OFD/FLOCK alive ⇔ the `holders[]` list for that description has a live process. Dead owners' locks are purged lazily whenever a conflict check meets them, and by every waiter that wakes (the waiter also waits on the holder's process handle for POSIX locks, 100–250 ms timeout slices for OFD/flock like Cygwin).
4. Blocking: waiter row `{key, owner, range, winpid, tid}` registered under the mutex; the thread then waits on its own named auto-reset event `{cid,winpid,tid}` (or a per-thread event handle + ownership by name) plus the process-signal event; unlock/close/exit `wake(key)` sets the events of rows with the same key. EINTR: wake on signal and return EINTR; restart handling (SA_RESTART) belongs to the generic syscall restart logic.
5. **Deadlock detection (POSIX only, like Linux):** before sleeping, DFS over the wait-for graph: `blocker owner → rows in waiters[] whose owner == blocker → their blockers`, depth-limited (Linux uses 10); reaching `me` ⇒ EDEADLK. Because the whole table is in one section under one mutex the graph is exact, not Cygwin's heuristic. OFD/flock: no detection (Linux doesn't either).
6. Release on close: `FdTable::close/set(dup2 overwrite)/close_range/exec CLOEXEC/exit` call `locks::fd_closed(file)`; fast path = a per-process `HashSet<key>` of keys on which this process holds POSIX locks (O(1), no mutex when empty). Description locks are released by `Drop` of the description (`Desc`), which must run in *every* holder process — the last holder's drop removes the rows (this is what `Desc::drop` in `locks.rs` does).
7. `F_GETLK`: returns lock info with `l_pid` = Linux pid of the holder; OFD ⇒ -1. `l_whence` SEEK_CUR/SEEK_END need the description position / file size (use `f.pos` and `f.size()`).
**Review of the in-tree `locks.rs` (reading only):**
- **Key stability bug** — `locks::key()` = `node.st_ino()` which changes on copy-up (C-G7). Use the origin-id `st_ino` (C-G7 fix) or `(layer==0 ? ino : origin)`; add a regression test: process A locks a lower-layer file (opened O_RDONLY, shared lock), process B opens it O_RDWR (copy-up), B's exclusive lock must conflict.
- Keys of `/dev/shm` files, bind-mount files (C4) and virtual nodes: define a key for host-backed nodes = NTFS `FileId` (128-bit → hash) + volume serial; for virtual nodes return EINVAL/ENOLCK like Linux procfs (locks on /proc files work on Linux but nobody uses them).
- Locks on `FileKind::Dir`: allowed on Linux (flock on directories works) ✓.
- Add the same table to the **fork-child** snapshot for OFD/flock descriptions only (POSIX locks must *not* be inherited) ✓ (`Desc::share(child)` exists); verify that exec keeps POSIX locks: in winlinux an `execve` replaces the guest image — check whether this is the same host process (then keep) or a new one (then re-own rows to the new winpid, Cygwin's `fixup_lockf_after_exec`).
- Add tests: sqlite multi-process (`sqlite3` CLI ×4 doing writes + `.timeout`), `flock -n`/`flock` serialization with `sleep`, `F_SETLKW` EINTR via SIGALRM, EDEADLK (2 processes, crossing ranges), kill -9 of a holder releases, fork child does **not** hold parent's POSIX lock but does hold its OFD lock, close of an unrelated dup of the same file releases POSIX locks.
**Size:** the module exists (~620 LOC); remaining ≈ key fix + tests + capacity ≈ 1 day. **Prio P0 (already running).**

---

### C3 — inotify — P1

**Linux.** `inotify_init1(IN_NONBLOCK|IN_CLOEXEC)`, `inotify_add_watch(fd, path, mask)` → wd (merges masks for the same inode; `IN_MASK_ADD`, `IN_ONESHOT`, `IN_ONLYDIR`, `IN_DONT_FOLLOW`, `IN_EXCL_UNLINK`), `inotify_rm_watch` (queues `IN_IGNORED`). Events: `IN_ACCESS, IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE, IN_CLOSE_NOWRITE, IN_OPEN, IN_MOVED_FROM/TO` (shared `cookie`), `IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MOVE_SELF, IN_UNMOUNT, IN_Q_OVERFLOW, IN_IGNORED`, `IN_ISDIR` flag.
Delivered as `struct inotify_event {i32 wd; u32 mask; u32 cookie; u32 len; char name[len]}` (name NUL-padded to 4/8-byte multiple) via `read()` (EINVAL if buffer too small, `FIONREAD` works), `poll/epoll`-able. Consecutive identical events are coalesced. Watches on a directory report events for its *children* with `name`; events on the watched object itself carry no name.
Limits `/proc/sys/fs/inotify/max_user_watches|instances|queued_events` (readers like webpack/VS Code read them).
**Needed by.** node (`fs.watch`, chokidar, nodemon, webpack/vite dev servers), Python watchdog/`inotify_simple`, Go fsnotify (Caddy, Hugo, Prometheus/Grafana config reload, Traefik file provider), `inotifywait`/`inotify-tools` entrypoint scripts, nginx-proxy/docker-gen, Jekyll, rsyslog `imfile`, logstash/filebeat, supervisord-event listeners, Dropbox-style sync tools, Java `WatchService`. Many fall back to polling if `inotify_init` fails (ENOSYS today): the failure mode is usually "feature off", sometimes a crash (`ENOSYS` surfaced as `Error: ENOSYS: function not implemented, watch` in node — fatal for `npm start` of CRA-style dev servers when `fs.watch` is used without a polling fallback).

**Design — events are generated by *us*, not observed.** Every container-visible write goes through the VFS, so the source of truth is our own call sites; no host change monitoring is needed for overlay files.
1. **Event bus**: pagefile section `Local\winlinux-inotify-<cid>` (like `locks.rs`): header `{seq: AtomicU64, subscribers: AtomicU32, mutex}` + ring of fixed 320-byte records `{seq, key_obj: u64, key_parent: u64, mask: u32, cookie: u32, name_len: u16, name[255]}` (16 384 records ≈ 5 MB). Producers (`Overlay` mutations, `OpenFile` data paths) check `subscribers==0` (one relaxed load from the mapped header) and return — **zero cost when nobody watches**.
2. **Keys** = the stable origin-id `st_ino` (C-G7) of the object (for a directory: of the merged directory node). `key_parent` is the directory containing the name. A watch matches if `watch.key == key_obj` (self events, no name) or `watch.key == key_parent` (child events with name).
3. **Producers** (all in-process, after the transaction commits): `create`→`IN_CREATE`(parent), `remove`→`IN_DELETE`(parent)+`IN_DELETE_SELF`(obj, if nlink→0), `rename`→`IN_MOVED_FROM`/`IN_MOVED_TO` with one fresh cookie + `IN_MOVE_SELF`, `link`→`IN_CREATE`+`IN_ATTRIB`(obj), `set_meta`/xattr/truncate→`IN_ATTRIB`/`IN_MODIFY`,
   `OpenFile::write` success → `IN_MODIFY` (coalesce per fd until the next read of the queue), `open_node`→`IN_OPEN`, `read`→`IN_ACCESS`, `close` of last fd of the description → `IN_CLOSE_WRITE` (if it was opened writable) / `IN_CLOSE_NOWRITE`, `mkdir`→`IN_CREATE|IN_ISDIR`.
4. **Consumer**: `FileKind::Inotify{ cursor: AtomicU64, watches: Mutex<Vec<Watch{wd,key,mask,flags}>>, queue }`. `read()`/readiness scans ring records from `cursor` to `seq`, matches against the watch list, builds `inotify_event` records (merging identical consecutive ones), advances the cursor; if the producer overran the consumer (`seq - cursor > ring`) emit `IN_Q_OVERFLOW(wd=-1)`. Readiness for `poll/epoll/select` (events.rs) = "unread records match some watch" ⇒ add to `readiness()`; wake-up = a named manual-reset event the producers set (only when `subscribers>0`), later usable in the event-driven epoll (A1).
5. `inotify_add_watch(path)`: resolve with the same `lookup` (follow unless `IN_DONT_FOLLOW`), key = `st_ino` of the node; mounts/virtual nodes ⇒ ENOENT-like `EINVAL`. `fork`: Linux shares the inotify description (copy of fd table entry) ⇒ it must be shareable like a pipe: keep the queue in the *consumer's* process but let the child adopt (cursor,watches) as a snapshot (same approximation as A2/D41 for epoll); document.
6. **Host-backed mounts (C4)**: data is on NTFS and Windows tools can change it outside our VFS. For watches that resolve inside a bind mount, start a helper thread per (mount, watched dir) running `ReadDirectoryChangesExW(hDir, buf, 64 KiB, bWatchSubtree=FALSE|TRUE, FILE_NOTIFY_CHANGE_FILE_NAME|DIR_NAME|ATTRIBUTES|SIZE|LAST_WRITE|SECURITY, ReadDirectoryNotifyExtendedInformation)` with an overlapped handle opened `FILE_LIST_DIRECTORY, share R|W|D, FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OVERLAPPED`; translate
   `FILE_ACTION_ADDED→IN_CREATE`, `REMOVED→IN_DELETE`, `MODIFIED→IN_MODIFY` (size/last-write) or `IN_ATTRIB` (attributes/security), `RENAMED_OLD_NAME/NEW_NAME→IN_MOVED_FROM/TO` (adjacent records, same fresh cookie), publish them on the bus. For paths inside a host mount the VFS producers for *name events* are disabled (otherwise duplicates); VFS still produces `IN_OPEN/IN_ACCESS/IN_CLOSE_*` because Windows has no such notification.
   Pitfalls: RDCW is NTFS-only ("currently supported only for NTFS"), size/last-write notifications are delivered only when the file system flushed the change; a zero-length completion or `ERROR_NOTIFY_ENUM_DIR` means overflow ⇒ `IN_Q_OVERFLOW` (and re-scan); >64 KB buffer fails on network shares; the first call allocates a kernel buffer that lives with the directory handle; renaming/deleting the watched directory while the handle is open fails unless opened with `FILE_SHARE_DELETE`.
7. `/proc/sys/fs/inotify/{max_user_watches=524288,max_user_instances=128,max_queued_events=16384}` as virtual files; `/proc/self/fdinfo/N` inotify lines (VS Code/`lsof` only) skipped.
**Pitfalls.** `IN_MODIFY` volume: a `write()` loop produces thousands of events — coalesce at producer (don't publish if the previous record in the ring is the identical `(key,mask)` and unread) to avoid ring flooding; mmap writes (no VFS call) never generate `IN_MODIFY` (same on Linux for `msync`-less changes? Linux does generate on page writeback; ignore); events for files copied up while watched must still carry the origin key (C-G7) — otherwise a watch on a lower-layer file goes deaf after the first write.
**Size:** bus 250 + producers 150 + consumer/syscalls 300 + RDCW 250 + fixtures 150 ≈ 1100 LOC, 5–6 days; without RDCW (overlay only) 3–4 days. **Prio P1 (after bind mounts).**

---

### C4 — Bind mounts (`-v host:guest[:ro]`) and named volumes — P0 (user-visible)

**Linux/Docker semantics.** `-v /host/dir:/ctr/dir[:ro|:rw][,z..]`, `--mount type=bind|volume|tmpfs`, anonymous volumes (`VOLUME` in image), named volumes (`docker volume create`). The mount point is created in the container rootfs if missing; a bind mount can be a single *file*; a **new named volume is pre-populated from the image's content at the mount point** (copy-on-first-use), bind mounts hide the image content; `:ro` ⇒ EROFS on any mutation; the host's inode numbers/permissions are shown as-is (on Docker Desktop for Windows they are synthesized by the file-sharing layer: owner = container user, mode from the Windows ACL/attributes).

**Design.** Plug into the existing `is_mount` hook; resolution already returns `Resolved::Mount{at, rest}`.
- `Vfs.mounts: Vec<MountEntry{ at: Comps, kind: Host(HostFs) | Volume(Overlay), ro: bool }>`; `Vfs::is_mount` consults the table (longest-prefix match, ancestors included for nested mounts) instead of the 3 hard-coded names; `/proc,/dev,/sys` remain virtual entries. **Also fixes C15**: evaluate `is_mount` *before* looking the component up and create missing mountpoint directories/files in the upper layer at container creation (Docker does the same).
- **Named volumes → a second writable layer, not NTFS names.** A volume is a `Layer::open_rw(volumes/<name>/meta.redb, Some(volumes/<name>/data))` wrapped in its own `Overlay::new(store, upper, vec![])` — exactly the upper-layer machinery (logical names, no Windows restrictions, full POSIX metadata, same locks/inotify/permission code paths). Docker volumes are opaque to the user anyway. Pre-population: when the volume is created and the target dir exists in the image, copy the merged directory subtree into it once (marker in `meta`).
  `Process`-level ops take `&Overlay`; `Target::Ov` carries which overlay (`ov: Arc<Overlay>` or index) so `stat/open/...` dispatch is unchanged.
- **Bind mounts → `HostFs` backend over NT paths.** Everything goes through `NtCreateFile` (declare in the same way the project already declares other ntdll APIs; no raw-dylib) with `\??\C:\…` NT paths, **not** Win32 paths: that avoids Win32 normalisation (trailing dots/spaces stripped, `CON`/`NUL` device names, `/`→`\`, `MAX_PATH`).
  *Path walk*: keep an open directory handle for the mount root; walk components with relative `NtCreateFile(RootDirectory=h, FILE_OPEN_REPARSE_POINT)`; if a component is a reparse point, read it (`FSCTL_GET_REPARSE_POINT`) and resolve **ourselves in the container namespace** (target `/x` means container `/x`, relative targets relative to the parent) — never let NT follow it (also prevents escape out of the mount through a host symlink/junction, a CVE class in container runtimes).
  *Name mapping*: bijective escape for characters illegal on NTFS (`< > : " | ? *` backslash, control chars 1–31, trailing space/dot) → `U+F000 + ch` (the Cygwin/SFU convention); invalid UTF-8 byte names are not representable ⇒ EINVAL on create, readdir skips-with-warning; names > 255 UTF-16 units ENAMETOOLONG.
  *Case*: NTFS is case-insensitive by default. Setting a directory case-sensitive (`NtSetInformationFile(FileCaseSensitiveInformation, FILE_CS_FLAG_CASE_SENSITIVE_DIR)`, = `fsutil file setCaseSensitiveInfo`) **requires elevation and an empty directory** and is inherited by new subdirectories only outside WSL1 mode — so it cannot be applied to a user's existing project tree. Default for host mounts: case-insensitive-preserving; make lookups *exact-case checked* (after the open, compare the returned `FileNameInformation` last component with the requested name; mismatch ⇒ ENOENT) and creation of a name that differs only by case from an existing one ⇒ EEXIST — this gives Linux-compatible results for correct programs at the cost of one query per open (cache by directory FileId). Offer `case=sensitive` per mount when the target directory is empty and the engine is elevated.
  *Metadata* (NTFS has no uid/gid/mode): two modes per mount, like WSL's `metadata` option. **default (no metadata)**: uid/gid = the mount owner (container's `--user`, default 0/0), mode = `0755` for directories, `0755` for files that have the exec bit semantics of WSL DrvFs (Windows files appear as `rwxrwxrwx` masked by `fmask/dmask`; choose `0644` + `+x` if the file has `.sh`/`#!` or is in the PATH of the user? — recommended: **files 0755, dirs 0755, honour `FILE_ATTRIBUTE_READONLY` by removing write bits** so `-v $PWD:/app` scripts are executable), `chmod/chown` accepted and stored only in **metadata mode**; without metadata they succeed as no-ops (like `fuse` with `default_permissions` off) — except READONLY toggling for `chmod a-w`.
  **metadata mode** = WSL1-compatible NTFS extended attributes, so a file written by WSL and by us agree: EAs `$LXUID`, `$LXGID`, `$LXMOD` (each a 4-byte little-endian `u32`, `$LXMOD` includes the `S_IFMT` type bits) and `$LXDEV` (device numbers, used for char/block nodes; the ntfs3 driver treats it as one 32/64-bit value, `FILE_STAT_LX_INFORMATION` exposes `LxDeviceIdMajor/Minor`), written with `NtSetEaFile` (`FILE_FULL_EA_INFORMATION` chain, EA flags 0) or atomically at creation via `NtCreateFile`'s `EaBuffer`; read back for *all four plus times, nlink, FileId, reparse tag in a single call* with `NtQueryInformationFile(FileStatLxInformation)` (`FILE_STAT_LX_INFORMATION`: FileId, 4 times, sizes, attributes, ReparseTag, NumberOfLinks, EffectiveAccess, LxFlags{HAS_UID=1,HAS_GID=2,HAS_MODE=4,HAS_DEVICE_ID=8,CASE_SENSITIVE_DIR=0x10}, LxUid, LxGid, LxMode, LxDeviceIdMajor/Minor; class number to be taken from `phnt`/`ntifs.h`: `FileStatInformation=68`, `FileStatLxInformation=70`, `FileCaseSensitiveInformation=71` — verify once). Missing EAs ⇒ fall back to the default mapping.
  Special files: symlinks/FIFOs/sockets/devices use WSL's reparse tags (`IO_REPARSE_TAG_LX_SYMLINK 0xA000001D`, `AF_UNIX 0x80000023`, `LX_FIFO 0x80000024`, `LX_CHR 0x80000025`, `LX_BLK 0x80000026`; per Microsoft "any file that is not a regular file or directory … also has an NTFS reparse point"); the LX symlink payload layout and whether `FSCTL_SET_REPARSE_POINT` with a third-party tag works without `SeCreateSymbolicLinkPrivilege` must be **verified empirically** (not documented). Fallback that needs nothing: a regular file with `FILE_ATTRIBUTE_SYSTEM` and a magic header (Cygwin's `!<symlink>` format) for symlinks, and EAs for FIFOs/devices.
  *Atomic/POSIX ops*: **unlink** = open with `DELETE|FILE_READ_ATTRIBUTES`, share R|W|D, `FILE_OPEN_REPARSE_POINT`, then `NtSetInformationFile(FileDispositionInformationEx, FILE_DISPOSITION_DELETE|FILE_DISPOSITION_POSIX_SEMANTICS|FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)` ⇒ the name disappears immediately while open handles keep working (Win10 1709+, NTFS); `STATUS_CANNOT_DELETE` means read-only *or an existing mapped view* ⇒ fall back to rename-to-`.winlinux-del-<n>` in the same directory + delete-on-close. **rename** = `FileRenameInformationEx` with `FILE_RENAME_REPLACE_IF_EXISTS|FILE_RENAME_POSIX_SEMANTICS|FILE_RENAME_IGNORE_READONLY_ATTRIBUTE` (replace a target even with open handles; existing handles keep the *replaced* file) — **but a directory cannot be renamed while any file below it is open** (Microsoft: "A directory cannot be renamed if it or any of its subdirectories contains a file that has open handles"): return EBUSY for dirs in that case (documented limitation; `mv dir` degrades to copy+delete in `mv`). **hardlink** = `FileLinkInformationEx`/`CreateHardLinkW` (NTFS ≤ 1023 links, same volume ⇒ `EXDEV` across volumes), **fsync** = `FlushFileBuffers`, **truncate/sparse** = `FSCTL_SET_SPARSE`, **times** = `FileBasicInformation` (100 ns; mtime/ctime native, ctime = ChangeTime), **statfs** = `NtQueryVolumeInformationFile(FileFsFullSizeInformation)`.
  *Handles*: open files with `FILE_SHARE_READ|WRITE|DELETE` always; the `OpenFile` for host files stores the handle + `(volume serial, FileId)` identity (used as lock/inotify key, `st_ino`); hardlinks share the FileId ⇒ correct `st_nlink/st_ino` for free.
  *Read-only*: `ro` ⇒ EROFS in every mutating entry point (also `O_WRONLY|O_RDWR|O_TRUNC` opens and `chmod/utimens`), checked before touching NT.
  *File mounts*: a mount whose host target is a file: `Resolved::Mount` with empty `rest` returns the host file node; mountpoint in the upper is an empty regular file. Replacing the file by rename on the host (editors) changes identity — Docker has the same property.
  *Reading cost*: cache `FileStatLxInformation` per (dir FileId, name) for ~1 s (readdir returns `FileIdExtdDirectoryInformation` incl. reparse tag ⇒ `d_type` without extra opens). Invalidate via the RDCW thread when a watch exists, else by TTL.
  *Mixed*: operations spanning mounts (rename/link across mount boundary) ⇒ EXDEV, as Linux.
- **CLI**: parse `-v`/`--mount` in the future `winlinux run`; reject host paths with `..` escapes; map `C:\Users\x\proj` ⇄ Docker-style `/c/Users/x/proj`; create the container-side mountpoint in the upper layer.
**Pitfalls.** Windows Defender real-time scanning on bind-mounted source trees (node_modules) is the dominant cost: recommend an exclusion for the data root and document it. NTFS `LastAccessTime` updates are disabled by default on modern Windows (`fsutil behavior query disablelastaccess`) ⇒ atime = mtime fallback. Long paths: NT paths have no `MAX_PATH` limit. Files with multiple data streams are ignored. Network drives/SMB: no POSIX-delete semantics, no RDCW buffers > 64 KB, no EAs (reject with a clear error).
**Size:** mount table + volume layer 300 LOC (3 days); `HostFs` (stat/readdir/open/create/mkdir/unlink/rmdir/rename/link/symlink/readlink/meta/statfs) ≈ 1500 LOC + fixtures (2–3 weeks incl. the metadata/reparse experiments). **Prio P0: volumes first (3 days, unblocks `VOLUME` images such as postgres/mysql/redis data dirs), then host bind mounts.**

---

### C5 / mtime, ctime, atime — P1 (this is "(f)")

**Rules (Linux).** mtime+ctime: `write`, `truncate/ftruncate` (always, even same size), `fallocate`, mmap write-back; ctime only: `chmod`, `chown`, `link/unlink` (the file), `rename` (the file), xattr set/remove, `utimensat` (ctime = now); directory mtime+ctime: create/unlink/rmdir/rename/link/symlink/mknod of an entry; atime: read (`relatime`: only if atime ≤ mtime/ctime or older than 24 h), `getdents`, `execve`. `utimensat(UTIME_NOW|UTIME_OMIT)`, nanosecond fields; `birth time` for `statx`.
**Design.**
- Inode v2 adds `atime(+nsec)`, `ctime(+nsec)`, `btime(+nsec)`; decode v1 with `ctime=atime=btime=mtime` (the `encode` already has a version byte).
- Upper **regular files**: authoritative times come from the NTFS file itself: `GetFileInformationByHandleEx(FileBasicInfo)` → `LastWriteTime` (mtime), `ChangeTime` (ctime), `CreationTime` (btime), `LastAccessTime` (atime, but see below); FILETIME→(sec,nsec) = `(t − 116444736000000000)/10⁷`, `((t − epoch) % 10⁷) × 100`. The kernel updates them on every write/extend/truncate through any handle in any process: **zero VFS bookkeeping, correct under multi-process, and it replaces `size_of`** (same call also returns EOF via `FileStandardInfo`/`FileAllInformation`). `utimensat` sets LastWriteTime/LastAccessTime via `FileBasicInformation`; **gotcha:** setting LastWriteTime freezes it for *that handle* only; ChangeTime always becomes "now" (matches Linux's ctime = now on utimes).
- **Directories and special inodes** (DB-only): `Writer::touch(ino, now)` inside the same transaction as the mutation: parent dir `mtime=ctime=now` on create/remove/rename/link; the object `ctime=now` on link/unlink/rename/chmod/chown/xattr; use `GetSystemTimePreciseAsFileTime` (not `now_secs()`).
- **atime**: declare `noatime`-like behavior (Docker overlay's `relatime` is invisible to nearly all programs) — report `atime = max(stored atime, mtime)`; only explicit `utimensat` stores atime. NTFS last-access updates are disabled by default on current Windows, so do not read `LastAccessTime`.
- Lower (image) inodes: times are the tar values; ctime = mtime (Docker shows extraction time; irrelevant).
- `stat_node`/`fstat_file` merge DB inode + NTFS basic info (one `FileBasicInfo` call for upper regular files).
**Pitfalls.** `std::fs::Metadata::modified()` is 100 ns but `changed()` is unstable ⇒ use `GetFileInformationByHandleEx` (windows-sys feature `Win32_Storage_FileSystem`). Clock source: Linux `CLOCK_REALTIME_COARSE` granularity (~4 ms) vs NTFS 100 ns — fine. Keep `touch` of a hot directory (`/tmp`, `/var/tmp`) cheap: it's one row in an already-open write transaction.
**Size:** ~250 LOC (inode v2 80, stat merge 70, touches 60, utimens 40). **Prio P1 (cheap, fixes stale `.pyc`/importlib/make/pollers).**

---

### C6 — Hardlink to a lower-layer file during layer import — P1/P2

**Docker semantics.** A layer tar may contain a `Link` entry whose target lives in a *previous* layer (e.g. `apt-get upgrade` of a package whose files were hard-linked: `/usr/bin/x86_64-linux-gnu-gcc-12` ↔ `gcc-12`; debian `perl` family; busybox applets in some images). `containerd`/overlayfs applies it on top of the lower snapshot: the target is copied up and linked, i.e. **the new name exists in the new layer with the target's content**.
**Design.** `extract_tar(store, stream, db_path, lower: &[Layer])`: on `E::Link` whose target is not in the current layer, resolve `t` through the lower stack top-down (respecting whiteouts/opaque, same `lookup` logic as `Overlay` over `lower`) and insert a **new inode record that copies the target's inode** (same `Data::Blob(hash)` — blobs are content-addressed, so no data copied) with `nlink = target.nlink + 1`; remember `origin = target identity` for st_ino consistency (C-G7). Hardlink entries whose target appears *later* in the same tar (allowed by GNU tar? no — links must follow their target) → error as today. Layers must be extracted bottom-up (they are applied in order; if the puller extracts layers in parallel, queue "pending hardlinks" and resolve after the lower layers have been committed).
**Pitfalls.** The skipped-link log (`ExtractStats.skipped`) is the only evidence today: add a gate step that fails the pull when `skipped` contains a hardlink. Identity of the two names differs (separate inodes) until copy-up links them — same as Docker.
**Size:** ~80 LOC. **Prio P1.**

---

### C7 — setgid directories — P2

**Linux.** A new file/dir in a directory with `S_ISGID` gets the **directory's gid** (not the creator's egid), and new *directories* also inherit `S_ISGID`; a new file in a non-`S_ISGID` directory gets egid. `chmod` by a caller not in the file's group (and without CAP_FSETID) clears `S_ISGID`.
**Needed by:** `/var/mail`, `/var/local`, `/usr/local` (Debian: `drwxrwsr-x root staff`), `/var/spool`, shared project dirs, `useradd` creating home with group, `adduser --system`.
**Design.** In `Process::create`/`Vfs::create_file` the parent `Node` is at hand (`pnode.inode.mode & S_ISGID` ⇒ `i.gid = pnode.inode.gid`; for `is_dir()` also set `S_ISGID`). Put the rule in `Overlay::create` (it knows the parent), not at 6 call sites. Test with a fixture. **Size:** 15 LOC. **Prio P2 (do with C1).**

---

### C8 — mknod of devices — P2

**Docker.** `CAP_MKNOD` is in the default set, but the cgroup device allowlist only permits creating `c 1:3 (null), 1:5 (zero), 1:7 (full), 1:8 (random), 1:9 (urandom), 5:0 (tty), 5:1 (console), 5:2 (ptmx), 136:* (pts)`; any other device ⇒ EPERM. FIFOs/sockets/regular: allowed.
**Design.** `sys.rs mknod`: for `S_IFCHR|S_IFBLK` allow iff `(major,minor)` in that table (block devices: EPERM always) and the caller has CAP_MKNOD; store the inode with `rdev`; `open_node` dispatches on `rdev` (C-G12). Today every case returns EPERM (acceptable for Docker's *other* devices). **Size:** 30 LOC. **Prio P2.**

---

### C9 — fsync/fdatasync/sync/syncfs/sync_file_range — P1 ("(e)", in progress)

**Linux.** `fsync(fd)`: file data + metadata durable; for a *directory* fd, the directory entries (creates/renames/unlinks inside it) durable. `fdatasync`: data and the metadata needed to read it. `sync/syncfs`: all dirty data. `sync_file_range`: hint, no durability guarantee. `O_SYNC/O_DSYNC` = fsync-like on each write.
**Needed by:** postgres (WAL, `pg_fsync` on files opened `O_RDONLY` during checkpoints; `wal_sync_method=fdatasync`; directory fsync after file creation), sqlite (`fsync` of journal + directory), redis AOF `appendfsync`, git, dpkg (`fsync` of every unpacked file; `--force-unsafe-io` skips), mysql/mongodb/etcd.
**Design / review of the current patch (`sys.rs` 74|75).**
1. Data: `FlushFileBuffers` (`File::sync_all`) / `NtFlushBuffersFileEx(FLUSH_FLAGS_FILE_DATA_ONLY)` for `fdatasync`. **Both require a handle with `FILE_WRITE_DATA|FILE_APPEND_DATA`** — the patch skips fds that are not `writable()`, so `fsync` on an `O_RDONLY` fd (valid on Linux; postgres/`fsync_fname` do it) silently does nothing. Fix: re-open the upper file by inode (`upper_file(ino)`, share R|W|D, `GENERIC_WRITE`) for the flush, or open upper files with write access always.
2. Metadata/directory durability: the DB must be flushed. With C-G14 (commits `Durability::None`) add `Layer::barrier()` = a no-op write transaction committed with `Durability::Immediate` (redb: a durable commit makes every earlier non-durable commit durable). Call it from `fsync(fd)` when the fd is a directory, a metadata-dirty file (created/renamed since last barrier: a cheap per-layer atomic "dirty generation" in the shared `meta` row), and from `sync/syncfs`. Without this, a host crash can lose a file whose *data* was fsynced (name missing) — the classic "fsync the directory" rule.
3. `sync()/syncfs()/sync_file_range`: keep a per-container registry of upper files written since the last sync (a bitmap in a shared section, set by `OpenFile::write`; ≈ 20 LOC) and flush those, or open `\\.\C:` and `FlushFileBuffers` (needs admin) — pragmatic choice: flush registry + barrier; `sync_file_range` = flush the one file.
4. `O_SYNC`/`O_DSYNC` ⇒ `FILE_FLAG_WRITE_THROUGH` on open (and flush on `F_SETFL`? Linux doesn't allow toggling O_SYNC with F_SETFL — ignore). `O_DIRECT` ⇒ ignore (requires sector-aligned I/O with `FILE_FLAG_NO_BUFFERING`; Postgres falls back when EINVAL — do **not** return EINVAL, accept silently).
5. `redb` itself: its commit protocol is crash-safe; with `Durability::None` + barrier we keep integrity (redb recovers to the last durable commit, so a crash can lose *recent metadata* — identical to ext4 without fsync — but the DB stays consistent). Files whose inode survives but dirent doesn't ⇒ orphan bytes in `upper/` (cleaned by an orphan sweep at start: inodes without any dirent and `nlink==0`).
**Size:** 100 LOC (barrier 30, registry 40, reopen-for-flush 30). **Prio P1.**

---

### C10 — memfd seals — P2

**Linux.** `F_ADD_SEALS(1033)`/`F_GET_SEALS(1034)` on `memfd_create(MFD_ALLOW_SEALING)` files: `F_SEAL_SEAL 1`, `SHRINK 2`, `GROW 4`, `WRITE 8`, `FUTURE_WRITE 16`. Sealed `WRITE` ⇒ `write/ftruncate/fallocate` EPERM, `mmap(PROT_WRITE, MAP_SHARED)` EPERM (and *existing* writable shared mappings make `F_ADD_SEALS(WRITE)` fail EBUSY); `SHRINK/GROW` constrain `ftruncate`/`fallocate`/write-past-EOF; `F_SEAL_SEAL` forbids more seals; `memfd_create` without `MFD_ALLOW_SEALING` starts with `F_SEAL_SEAL`.
**Needed by:** Firefox/Chromium (IPC shared memory), pulseaudio/pipewire, Wayland clients, `runc`/crun (they re-exec themselves from a sealed memfd — CVE-2019-5736 mitigation), systemd, Java ZGC?, glibc `posix_spawn`? (no). In a headless-browser or sandboxing image, missing seals → feature probing failure rather than crash.
**Design.** Seals belong to the *inode*, shared by every description and process (`SCM_RIGHTS` passes memfds). Extend `Pos`'s 8-byte shared cell (fpos.rs) to a 16-byte cell `{pos, seals}` once `share()` is called; before sharing keep a local `AtomicU32`. Check in `OpenFile::write`/`truncate`/`fallocate` and in `mmap` (`PROT_WRITE` + `MAP_SHARED` + `WRITE` seal → EPERM). memfd flags: `MFD_CLOEXEC 1`, `MFD_ALLOW_SEALING 2`, `MFD_HUGETLB` (ignore); name appears in `/proc/self/fd/N` as `/memfd:<name> (deleted)`. The current `memfd_create` creates an unlinked-after-open file in `/dev/shm` — which is **lost across fork** (C-G5) until that is fixed.
**Size:** 80 LOC. **Prio P2 (after C-G5).**

---

### C11 — getdents positions shared across fork — P2

**Linux.** A child inheriting a directory fd shares its offset (`getdents` in the parent, then in the child continues).
**Design.** `Pos::share()` for `FileKind::Dir` in `encode_file` (the Dir arm currently shares nothing); `getdents64` already stores the cursor in `f.pos` (index into the sorted snapshot). Because the child rebuilds the snapshot from the same directory, the index is meaningful as long as the directory is unchanged (true for the daemon patterns that matter). Also handle `lseek(dirfd, off≠0)` by keeping the snapshot. **Size:** 10 LOC. **Prio P3.**

---

### C12 — fallocate modes — P2

**Linux.** `FALLOC_FL_KEEP_SIZE(1)`, `PUNCH_HOLE(2, requires KEEP_SIZE)`, `ZERO_RANGE(0x10)`, `COLLAPSE_RANGE(8)`, `INSERT_RANGE(0x20)`, `UNSHARE_RANGE(0x40)`; mode 0 allocates blocks **and extends** the file (`posix_fallocate`).
**Design.** Make upper files sparse at creation (`DeviceIoControl(FSCTL_SET_SPARSE)`, a no-cost call) so `ftruncate` growth and `lseek` past EOF create holes; mode 0: `SetFileInformationByHandle(FileAllocationInfo)` to *reserve* clusters (so ENOSPC is reported at fallocate time — postgres relies on it for WAL segments) and `FileEndOfFileInfo` to extend; `KEEP_SIZE`: allocation only; `PUNCH_HOLE|KEEP_SIZE` and `ZERO_RANGE`: `FSCTL_SET_ZERO_DATA(FILE_ZERO_DATA_INFORMATION{FileOffset, BeyondFinalZero})` (deallocates when the file is sparse; otherwise writes zeros — correct either way); `COLLAPSE/INSERT_RANGE`: `EOPNOTSUPP` (what ext4-less filesystems return; fstrim/qemu cope). `SEEK_DATA/SEEK_HOLE`: `FSCTL_QUERY_ALLOCATED_RANGES` (sparse files) instead of the current constant answers. Needed by: postgres WAL, sqlite `PRAGMA` hole punching (rare), qemu-img, `fallocate(1)`, torrent clients, Docker-in-Docker images, MySQL InnoDB (punch hole for page compression).
**Size:** 120 LOC. **Prio P2.**

---

### C13 — overlay root inode and /proc/self/fd — P3

`Overlay::root()` returns the upper layer's root record (created as `Inode::dir(0o755)`, mtime 0) — the image's `./` entry (mode/uid/gid/mtime of the top-most layer that has one, or the merge) is ignored. Fix at container creation: copy the top-most image root inode (`mode,uid,gid,mtime`) into the upper root (also fixes `ls -ld /` and `chmod 1777`-style images), default mtime = image creation time instead of 0. `/proc/self/fd` omits its own directory fd because `proc_info()` snapshots `fd_paths` before the `openat` fd is inserted — acceptable; fix by building the list lazily at `getdents` of that directory. **Size:** 20 LOC. **Prio P3.**

---

### C14 — chroot, mount/umount/pivot_root/unshare/setns — P1 ("(g)")

**Linux.** `chroot(path)` needs `CAP_SYS_CHROOT` (Docker grants it): changes the calling process's root directory (inherited by children and kept across `execve`; cwd unchanged, `..` at the new root stays at the root, absolute symlinks restart at the new root, `/proc/self/root`
shows it, `getcwd` returns `(unreachable)/…` if cwd is outside). Docker's default seccomp profile returns **EPERM** for `mount, umount2, pivot_root, unshare, setns, clone(CLONE_NEW*), keyctl/add_key/request_key, bpf, perf_event_open, userfaultfd, open_by_handle_at, kexec*, init_module/finit_module/delete_module, swapon/swapoff, reboot, settimeofday/clock_settime/adjtimex, sethostname/setdomainname, acct, quotactl, iopl/ioperm`, the new mount API (`open_tree, move_mount, fsopen, fsconfig, fsmount, fspick, mount_setattr`) — gated by `CAP_SYS_ADMIN`/`SYS_TIME`/`SYS_MODULE`… which the default set lacks. (`ptrace` is allowed on kernels ≥ 4.8: B12.)
**Needed by (chroot):** sshd privilege separation (`chroot /var/empty`), lighttpd/proftpd/vsftpd/postfix/bind/unbound/dnsmasq chroot options, `debootstrap`, `apk --root`/`dpkg --root` (use `--root`, not chroot, mostly), build tools that `chroot` into a fresh rootfs, `fakechroot`-less test harnesses. Today ENOSYS ⇒ daemons abort ("chroot: Function not implemented") instead of logging EPERM and continuing.
**Design.**
- `Process.root: Mutex<Comps>` (default empty), saved/restored in the fork snapshot like `cwd` (fork.rs) and kept across `exec`. `chroot(161)`: resolve `path` (must be a directory; search permission, C1), require `CAP_SYS_CHROOT` ⇒ else EPERM; set `root = comps`. Mounts (`/proc,/dev,/sys`, C4) are keyed by absolute canonical comps, so they are **not** visible inside a chroot unless a mount table entry exists for the new location (correct Linux behaviour: a chroot'd process doesn't see `/proc`).
- `Overlay::resolve(base, path, follow, is_mount, root: &[Vec<u8>])`: start `nodes = walk(root)` and `comps = root.clone()`; `root_depth = root.len()`; absolute path or absolute symlink ⇒ `comps.truncate(root_depth); nodes.truncate(root_depth+1)`; `".."` pops only if `comps.len() > root_depth`. `Process::lookup`, `file_path()`, `getcwd` (79: strip prefix, `(unreachable)` when not under root), `/proc/self/root` (`virt_lookup [self, root]` currently `/`), `/proc/self/cwd`, `fchdir/chdir`, `openat(dirfd)` bases all strip/handle `root`. `chroot(".")` after `fchdir(outside_fd)` escapes — same as Linux for a root process with CAP_SYS_CHROOT, don't try to block it.
- Table of EPERM syscalls (numbers x86-64): `mount 165, umount2 166, pivot_root 155, swapon 167, swapoff 168, reboot 169, sethostname 170, setdomainname 171, settimeofday 164, acct 163, iopl 172, ioperm 173, init_module 175, delete_module 176, quotactl 179, kexec_load 246, add_key 248, request_key 249, keyctl 250, perf_event_open 298, finit_module 313, kexec_file_load 320, bpf 321, userfaultfd 323, open_by_handle_at 304, unshare 272, setns 308, open_tree 428, move_mount 429, fsopen 430, fsconfig 431, fsmount 432, fspick 433, mount_setattr 442, clock_settime 227 (needs SYS_TIME), clock_adjtime 305, adjtimex 159`. Return **EPERM** (what Docker returns) rather than ENOSYS, because programs treat the two differently (ENOSYS ⇒ "try an alternative", EPERM ⇒ "not allowed, give up cleanly").
- `/proc/self/mountinfo` stays static; `mount --bind` etc. fail with EPERM like in a non-privileged container.
**Pitfalls.** Relative `exec` after `chroot`: the loader resolves the interpreter and libraries through the same `lookup` ⇒ it sees only the new root (correct); the *engine's* internal uses of absolute paths (`put_file`, resolv.conf) must bypass `root`. `chroot` + `/proc/self/exe` readlink: strip prefix.
**Size:** chroot 120 LOC, EPERM table 40 LOC. **Prio P1 (EPERM table: do now, 1 hour; chroot with C1).**

---

### C15 — mount points need directories in the image — P2

`Vfs::is_mount` only fires after `Overlay::lookup` found the component, and `/proc,/dev,/sys` are hard-coded. For images without them (distroless, `scratch` + static binary, minimal `busybox` builds) the first access returns ENOENT. Fix: (1) in `resolve`, test `is_mount(comps+c)` **before** the lookup (`Resolved::Mount` without a node); (2) at container creation create mountpoint directories (`/proc`, `/sys`, `/dev`, `/dev/shm`, `/dev/pts`, bind/volume targets, `/etc/resolv.conf`, `/etc/hosts`, `/etc/hostname` files) in the **upper** layer (Docker/runc do this too). **Size:** 30 LOC. **Prio P2 (with C4).**

---

### C16 — redb multi-process root cause / store robustness — P1

See §2-(i): experiment E1 (second, overlapped handle for `LockFileEx` through a custom `StorageBackend`) is the targeted fix; the gate stays until E1 passes 20 consecutive Go builds + the postgres/nginx gates. Also: set `Durability::None` (C-G14), batch path walks (C-G15), and test crash-recovery (`taskkill /f` of the init process during a `tar x`, then re-open: redb must repair/rollback; add `scripts/` gate `s3-crash-upper`). The *design alternative* (metadata server) is compared in the table; do not start it unless E1 fails.
**Size:** E1 ≈ 250 LOC (backend + lock handle), 1–2 days. **Prio P1.**

---

### C17 — unlink/rename of open files, O_TMPFILE, linkat(AT_EMPTY_PATH) — P2 ("(h)")

**What works today (by construction):** upper file bytes live in `upper/<ino>`, opened by `std::fs` with `FILE_SHARE_READ|WRITE|DELETE`, and `Overlay` namespace operations never touch the host file's name, so *rename of an open file* is free and *unlink of an open file* removes only the dirent+inode record; `drop_link` then deletes the host file (std uses POSIX delete semantics where available: `FILE_DISPOSITION_POSIX_SEMANTICS` — the name disappears at once and existing handles keep working; Microsoft docs for `FILE_DISPOSITION_INFORMATION_EX`). Mapped views make delete fail with `STATUS_CANNOT_DELETE` (leak, C-G17).
**What is wrong / missing** (each needs a fixture): (1) `fstat` of an unlinked open file returns `nlink=1`/stale (C-G8); (2) the fd is lost across `fork` (C-G5); (3) `fchmod/fchown/futimens` on it → ENOENT (C-G9); (4) `O_TMPFILE` → EOPNOTSUPP (Python/glibc fall back; systemd, newer `tempfile`, git ≥2.x `core.fsyncObjectFiles`? no; `mkstemp` users unaffected); (5) `linkat(fd,"",AT_FDCWD,new,AT_EMPTY_PATH)` and `linkat(AT_FDCWD,"/proc/self/fd/N",…,AT_SYMLINK_FOLLOW)` resolve via `comps` ⇒ fail for unlinked files and for the `/proc/self/fd` link (FdLink→`Target::Virt`→EPERM); (6) `rename` onto a file that is open elsewhere is fine (host name untouched), but `rename` across the whiteout logic is the C-G3 problem.
**Design.** *Identity-based fds* (C-G5/G9/G11): `FileKind::Host{file, ino, layer0: bool, node}` and `Overlay::{set_meta_ino, link_ino(ino, dir, name), inode_by_ino(ino)}`. *Unlink-while-open bookkeeping*: `drop_link` at `nlink==0` keeps a **tombstone** record `{nlink:0, data:Upper}` when the inode is `Data::Upper` (cheap; 60 bytes) so `fstat`, `fchmod`, `linkat(AT_EMPTY_PATH)` still find it; the host file is removed immediately with POSIX delete (open handles survive) *only after the last description closed* is unknowable across processes, so delete the host file at once **only if no process has it open**: keep it simple — delete immediately (POSIX semantics keep open handles valid), and a startup/teardown **orphan sweep** removes tombstones. *O_TMPFILE*: allocate an upper inode with `nlink=0`, no dirent, `Data::Upper`, return an fd to it (`mode` applied, `O_EXCL` ⇒ cannot be linked); `linkat(AT_EMPTY_PATH)`/`/proc/self/fd` link → `link_ino` (sets dirent, `nlink=1`, drops the tombstone) — rejected when `O_EXCL` was given.
**Size:** 150 LOC after C-G5/G9. **Prio P2.**

---

### Additional designs requested

**(a) Where to hook permission enforcement** — C1 above (resolve callback for traversal; `Process::may()` per operation; fast path for DAC_OVERRIDE; exec set-uid).
**(b) POSIX locks** — C2 above. **(c) inotify** — C3 above. **(d) bind mounts/volumes** — C4 above. **(e) fsync durability** — C9 above. **(f) timestamps** — C5 above. **(g) chroot** — C14 above. **(h) hardlinks/unlink-while-open** — C6 + C17 above. **(i) store comparison** — §2-(i).

---------------------------------------------------------------------------------------------------------

## 3. Recommended order (dependency-driven)

| # | Work | Why now | Size |
|---|---|---|---|
| 1 | **Atomic mutations**: single-txn `create/remove/rename/link/set_meta`, race-safe + metacopy `copy_up` (C-G1, G2, G3, G10) | corrupts data today; everything else builds on it | 4–5 d |
| 2 | **O_APPEND atomic append** (C-G4), `win_errno` table (G16) | 10-line P0 fixes | 0.5 d |
| 3 | **Stable identity** (`origin` in inode v2 + `st_ino()`, C-G7) together with **timestamps** (C-G6/C5, inode v2 fields, NTFS times for upper files) | locks/inotify/sqlite/rm -rf depend on it; both need the same inode-format bump | 3 d |
| 4 | **Review/fix `locks.rs` key** + tests (C2) | in flight; key bug (G7) | 1 d |
| 5 | **Identity-based fds**: dup host handle into fork children, `FileKind::Host{ino}`, fstat refresh, `*_ino` meta ops, O_PATH, tombstones (C-G5, G8, G9, G11, C17) | fixes memfd/unlinked-fd across fork, fchmod-after-rename | 3 d |
| 6 | **Durability**: `Durability::None` + barrier, fsync on RDONLY fds & dirs, O_SYNC (C-G14, C9) | perf cliff (`tar x`) and DB safety | 1.5 d |
| 7 | **E1: redb overlapped-lock backend, drop the gate** (C16, C-G15 batching) | removes serialization, resolves F31 | 2 d |
| 8 | **Named volumes (second writable layer) + mountpoint creation + `-v` parsing** (C4a, C15) | unblocks `VOLUME` images (postgres/mysql data dirs) | 3 d |
| 9 | **EPERM table + chroot** (C14); setgid dirs (C7); mknod table (C8); root inode (C13); hardlink import (C6) | small, high-value correctness | 2 d |
| 10 | **Permission enforcement + capabilities + set-uid exec** (C1) | after 1-5 (needs stable node identity and the exec path) | 4–5 d |
| 11 | **Host bind mounts (`HostFs`)** (C4b) | large; needs C1 for owners and C3 for RDCW | 2–3 wk |
| 12 | **inotify** (overlay first, RDCW with bind mounts) (C3) | after identity + bind mounts | 4–6 d |
| 13 | seals (C10), fallocate/sparse (C12), dir-pos sharing (C11), statfs (G18), flat-dir sharding (G17), nlink of dirs (G13) | polish | 2–3 d |

Cross-agent notes: C-G7 (identity) also affects the F-area (cgroup/`/proc` keys) and `fork.rs`; C14's EPERM table is syscall-dispatch work that overlaps with the B-area owner (`sys.rs` is shared); the inotify bus and lock table both want "events set by name" — if A1 (event-driven epoll) is done first, expose a `register_wait_handle()` so inotify/locks plug into it.

---------------------------------------------------------------------------------------------------------

## 4. Sources

- Overlayfs (st_ino/xino, metacopy, redirect_dir/EXDEV, whiteouts, copy-up, hardlink breakage without `index`): https://docs.kernel.org/filesystems/overlayfs.html
- Cygwin POSIX/OFD/flock implementation on NT objects: https://github.com/cygwin/cygwin/blob/main/winsup/cygwin/flock.cc (mirror: https://sources.debian.org/src/libnewlib-nano/2.11.2-1/winsup/cygwin/flock.cc); OFD commit: https://cygwin.com/pipermail/cygwin-cvs/2025q3/016977.html; Cygwin notes: https://cygwin.com/cygwin-api/std-notes.html
- Linux `fcntl(2)` (POSIX vs OFD locks, F_GETLK/EDEADLK): https://man7.org/linux/man-pages/man2/fcntl.2.html ; `flock(2)`: https://man7.org/linux/man-pages/man2/flock.2.html ; sqlite file locking: https://www.sqlite.org/lockingv3.html
- WSL metadata EAs (`$LXUID/$LXGID/$LXMOD/$LXDEV`, reparse points for special files): https://learn.microsoft.com/en-us/windows/wsl/file-permissions ; EA value format as consumed by the Linux ntfs driver: https://gbmc.googlesource.com/linux/+/refs/heads/master/fs/ntfs/ea.c ; `FILE_STAT_LX_INFORMATION`: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_stat_lx_information
- Per-directory case sensitivity (elevation, empty dir, inheritance, WSL1 exception): https://learn.microsoft.com/en-us/windows/wsl/case-sensitivity ; https://devblogs.microsoft.com/commandline/improved-per-directory-case-sensitivity-support-in-wsl/
- Rename semantics and the open-handle rules (`FILE_RENAME_POSIX_SEMANTICS`, directory with open children): https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information
- POSIX delete (`FILE_DISPOSITION_POSIX_SEMANTICS`, `STATUS_CANNOT_DELETE` on mapped views): https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information_ex
- `ReadDirectoryChangesExW` (extended info, overflow, NTFS-only): https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-readdirectorychangesexw
- Docker default seccomp/capabilities: https://docs.docker.com/engine/security/seccomp/ ; runtime caps: https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities
- redb 5.0.1 sources (this machine): `~/.cargo/registry/src/*/redb-5.0.1/src/tree_store/page_store/file_backend/range_lock.rs` (blocking `LockFileEx` on the I/O handle), `src/db.rs` (`ConcurrencyMode`, `StorageBackend`), `docs/design.md` §"Multi-process concurrency".

Not verified (flagged in the text): the numeric values of `FileStatLxInformation`/`FileCaseSensitiveInformation` info classes and the LX reparse-tag payload/privilege requirements; the measured cost of redb `Durability::Immediate` commits; the F31 root-cause hypothesis (experiment E1 is the test).
