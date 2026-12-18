# HANDOFF — winlinux (native Linux containers on Windows, no VM)

> **Next agent: start here.** Read this whole file once, then follow
> "How to continue" at the bottom. The design source of truth is
> `Native Linux Containers on Windows.md` (the "design doc"); this file records
> what was actually built, every deviation from the design doc, every finding,
> and every open issue. Keep it updated after each ticket (append to the log,
> edit status tables in place). Do not trim history.

---

## 1. Goal (from the user)

Build a translation layer that runs unmodified Linux Docker containers natively
on Windows without Linux virtualization (no Hyper-V / WSL2 / VM): load Linux
x86-64 ELF binaries into a Windows process, run them natively on the CPU,
translate Linux syscalls to Win32/NT, and provide the container filesystem
(OCI layers) in user space. Test thoroughly at all levels (design doc §4.3:
unit tests -> Linux micro-fixtures -> differential strace -> real images).

The design doc's 7 stages (0..6) and ticket IDs (S0-01 ... S6-03) are used here.

## 2. Current status (update in place)

| Ticket | Status | Notes |
|---|---|---|
| S0-01 workspace + harness | DONE | crates created lazily (see §4 D1). `.harness/feature_list.json`, `scripts/init.ps1`, `HANDOFF.md`, `CLAUDE.md` |
| S0-02 OCI puller | DONE | `engine-vfs/src/registry.rs` (ureq, not oci-client: §4 D3) |
| S0-03 blob store + layer redb | DONE | `store.rs`, `layer.rs`, `inode.rs` |
| S0-04 overlay VFS + CLI | DONE (bind mounts pending) | `overlay.rs`; `winlinux pull/images/inspect-fs`. Host bind mounts (`-v`) moved to S1-04/S3 |
| S1-01 memory + ELF loader | IN PROGRESS | |
| S1-02 trampoline + VEH | TODO | |
| S1-03 syscall rewriter | TODO | |
| S1-04 boot syscalls + run | TODO | |
| S2..S6 | TODO | see design doc §5 |

Verified real-world results so far:
- `winlinux pull alpine:3.20` (1 layer, 517 entries), `debian:bookworm-slim`
  (4226 entries, merged-/usr symlinks correct), `node:22-alpine` (4 layers,
  multi-layer merge OK) — all digests verified, `inspect-fs` output matches Linux.
- 7 overlay tests + 2 registry/inode unit tests + 1 abi test pass.

## 3. Environment & toolchain (READ — non-obvious)

Machine: Windows 11 Pro 10.0.26200, 8 cores, **no MSVC Build Tools, no Windows
SDK, no WSL, no Docker, no gcc/clang**. Only rustup/cargo (Rust 1.100).

* **Toolchain = `stable-x86_64-pc-windows-gnu`** (pinned in `rust-toolchain.toml`).
  The default msvc toolchain cannot link (no `link.exe`; Git Bash's
  `/usr/bin/link` shadows it anyway). The gnu toolchain ships its own gcc-driver
  + ld + MinGW import libs.
* **raw-dylib does not work here.** windows-sys >= 0.60 (via `windows-link`)
  uses `kind = "raw-dylib"`; on windows-gnu rustc then needs `dlltool`. The
  bundled GNU dlltool needs `as` (not shipped). Using `llvm-ar` renamed to
  `dlltool.exe` (llvm-dlltool mode) *builds* but produces a **broken binary**:
  every llvm-dlltool import lib defines `__IMPORT_DESCRIPTOR_<dll>`; when two
  such libs for the same DLL are linked, one lib's IAT slots get no import
  descriptor, the loader never patches them, and the first call jumps to an RVA
  (crash "faulting module unknown, offset 0x5b1310"). Diagnosed by walking the
  PE import directory with a Python script (see §6 F4).
  **Fix in tree:** `vendor/windows-link` replaces windows-link 0.2.1 via
  `[patch.crates-io]`; its `link!` macro links `libwindows.0.53.0.a` from the
  `windows_x86_64_gnu` crate (classic GNU import lib). Also `schannel` is pinned
  to `=0.1.27` in `engine-vfs/Cargo.toml` because 0.1.31 inlines its own
  raw-dylib bindings. **If a new dependency fails with "error calling dlltool"
  or the exe crashes at startup with an unknown-module fault, that dependency
  uses raw-dylib: pin an older version or avoid it.**
* **No C compiler** => avoid crates with C code (ring, aws-lc, zstd-sys, cc
  builds). Use pure-Rust alternatives (ruzstd, flate2/miniz_oxide, native-tls
  via schannel).
* **Linux fixtures:** `rustc --target x86_64-unknown-linux-musl -C linker=rust-lld
  -C linker-flavor=ld.lld -C target-feature=+crt-static` produces real static
  Linux ELF binaries on this machine (static-pie by default; add
  `-C relocation-model=static` for ET_EXEC). `scripts/build-fixtures.ps1` builds
  every `tests/fixtures/*.rs` into `target/fixtures/<name>` and `<name>_nopie`.
* **Git Bash path mangling:** MSYS converts args like `/bin` into
  `C:/Program Files/Git/usr/bin`. When running `winlinux.exe` from the Bash tool
  use `MSYS_NO_PATHCONV=1`. PowerShell is unaffected.
* `cargo-nextest` / `cargo-deny` failed to install (no C compiler / msvc).
  Gates use `cargo test`. License check is manual for now (all deps so far are
  MIT/Apache/BSD/Zlib).
* Data root: `%LOCALAPPDATA%\winlinux` (override with env `WINLINUX_ROOT`).

## 4. Deviations from the design doc (with reasons)

* **D1** Crates are created when their stage starts (engine-abi, engine-vfs,
  cli-runner exist now; engine-cpu, engine-syscalls next; engine-net,
  engine-broker, docker-api-daemon, containerd-shim later). No empty stubs.
* **D2** windows-sys 0.61 (not 0.61.2 exactly — same) but linked via the
  vendor shim (§3). `FdKind` is grown incrementally instead of declaring types
  that don't exist yet.
* **D3** Registry client uses `ureq` 3 (sync, native-tls/schannel) instead of
  `oci-client` (async tokio+reqwest, heavier, C-crypto risk). Anonymous bearer
  token auth only; `~/.docker/config.json` credentials not yet supported.
* **D4** zstd via pure-Rust `ruzstd` (no C compiler).
* **D5** Layer metadata DB is keyed by the *compressed layer digest*
  (`layers/<hex>.redb`), written to tmp then renamed (crash-safe).
* **D6** Copy-up of a lower-layer *directory* on rename returns EXDEV (like
  overlayfs without redirect_dir). `mv` falls back to copy. Revisit if a
  workload needs it.
* **D7** Hardlink entries whose target is in a *lower* layer are skipped with a
  warning during extraction (logged in pull output). Not seen in tested images.
* **D8** Upper-layer regular file size is read from the host file
  (`Overlay::size_of`), since writes go straight to `upper/<ino_hex>`.
* **D9** Toolchain is windows-gnu, not msvc (§3).

## 5. Architecture as built (update as code lands)

```
crates/engine-abi      Linux x86-64 ABI: errno, flags, #[repr(C)] structs with
                       compile-time size asserts, syscall name table (0..462).
crates/engine-vfs      store.rs    blobs/sha256/<xx>/<hex>, tmp staging, put_blob (dedup)
                       inode.rs    Inode {mode,uid,gid,size,mtime,nlink,rdev,opaque,data,xattrs}
                                   + versioned compact encoding (roundtrip-tested)
                       layer.rs    redb tables: inodes(u64->bytes), dirents((parent,name)->ino,
                                   0 = WHITEOUT), meta(next_ino). extract_tar: whiteouts,
                                   .wh..wh..opq, PAX xattrs/uid/gid/mtime, hardlinks,
                                   devices, ZipSlip guard (".." rejected)
                       overlay.rs  Overlay{layers[0]=upper rw, lower ro top-first}.
                                   lookup (whiteout/opaque aware), readdir (merged, sorted),
                                   resolve (symlinks, 40-hop ELOOP, mount-point hook),
                                   copy_up, create, remove, rename, link, set_meta
                       registry.rs ImageRef parse, token auth, index->linux/amd64,
                                   digest-verified download, gzip/zstd sniffing
                       lib.rs      load_image, list_images, mount_container
crates/cli-runner      winlinux.exe (clap): pull, images, inspect-fs; crash.rs
                       prints fault rip as exe+offset
vendor/windows-link    raw-dylib-free windows-link replacement (§3)
```

## 6. Findings (facts discovered empirically — keep)

* **F1 FSGSBASE**: `rdfsbase/wrfsbase` work in user mode on this Windows 11
  build (probe in session 1).
* **F2 FS base is reset by Windows on context switch**: busy loop of 2 s saw
  75–100 resets; after *every* `Sleep(1)` the FS base was 0 again. => the
  trampoline must `wrfsbase` on every return to guest, and a VEH must repair
  FS on access violations from `fs:`-prefixed guest instructions (design §2.4).
* **F3 VEH does not clobber the SysV red zone**: with RSP on a private stack,
  128 bytes below RSP filled with a pattern, `ud2` -> VEH -> resume: pattern
  intact; the exception frame was written ~4 KiB below RSP. So `ud2` syscall
  fallback and FS repair are red-zone safe on this build.
* **F4 raw-dylib + llvm-dlltool => orphaned IAT slots** (see §3). Diagnostic
  recipe: `llvm-objdump -p exe` + walk import descriptors; IAT directory
  larger than the sum of descriptors' thunk arrays => orphaned imports.
* **F5** Windows Error Reporting event 1000 in the Application log gives the
  fault offset even without a debugger:
  `Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000} -MaxEvents 3`.

## 7. Open issues / TODO list (not yet tickets)

* Host bind mounts (`-v host:guest[:ro]`) not implemented yet (design S0-04
  step 5). Plan: a mount backend plugged into `Overlay::resolve`'s `is_mount`
  hook, using `\\?\` paths, FILE_SHARE_DELETE, FileRenameInfoEx POSIX flags.
* redb `MultiWriter` is configured for the upper layer but multi-process use
  is untested (needed in Stage 3 fork()).
* Registry: no credential support, no retry/resume of downloads.
* Upper inode mtime/size are not updated on write (size measured on disk).

## 8. Session log (append-only)

### Session 1 (2026-12-18)
* Read design doc fully. Probed toolchain; found no MSVC; switched to gnu.
* Ran CPU probes (F1–F3).
* Built engine-abi, engine-vfs, cli-runner (Stage 0). Hit and fixed the
  raw-dylib/llvm-dlltool crash (F4).
* Pulled alpine:3.20, debian:bookworm-slim, node:22-alpine successfully.

## 9. How to continue (instructions for the next agent)

1. `git log --oneline -n 10`, read §2 status + §7 open issues + latest §8 entry.
2. Run `powershell -NoProfile -File scripts/init.ps1` (fmt, clippy, fixtures,
   unit tests). It must print `ALL GREEN`. Fix regressions first.
3. Pick the first ticket in §2 that is not DONE; read its design doc section
   (§5 Stage N) and `.harness/feature_list.json` entry.
4. Keep tool output small: redirect long logs to `.harness/logs/`.
5. After finishing a ticket: run the gate, commit (`feat(S1-03): ...`), update
   §2, §4–§8 of this file and the ticket's `passes`/`verified_commit` in
   `.harness/feature_list.json`.
