> **Archive. Do not read it whole (144 KB).** This is the full handoff up to session 10, unchanged
> below this note. The current state is in `HANDOFF.md`. Use it to look up a decision or finding:
> `grep -n -A25 "\*\*D12\*\*" docs/archive/HANDOFF-archive.md` (findings: `"\*\*F34"`). Its status tables and
> "next steps" are out of date. New decisions, findings and session logs go at the END of this file.
> Files moved on 2026-12-25 (step 1 of `docs/PIPELINE.md`, its §4 has the table): older entries name the old paths, for example
> `scripts/NAME` is now in `scripts/{ci,dev,debug}/`, `tests/record` is `tests/truth/images`, `docs/research` is `docs/archive/research`.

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
| S1-01 memory + ELF loader | DONE (no vDSO, §4 D11) | `engine-cpu/src/{mem,elf}.rs` |
| S1-02 trampoline + VEH | DONE | `engine-cpu/src/cpu.rs` (global_asm enter/exit, VEH) |
| S1-03 syscall rewriter | DONE | `engine-cpu/src/rewrite.rs` |
| S1-04 boot syscalls + run | DONE | `engine-syscalls` (~150 syscalls), `winlinux run [--strace]` |
| S3-04 fork/execve/wait4 | DONE (no broker; §4 D16) | `engine-syscalls/src/fork.rs`, `pipe.rs`; process table + groups/sessions + /proc/<pid> (`proctab.rs`, D37); `init.ps1 -Stage 3` |
| S2-02 threads + futex | DONE | `lib.rs` spawn_thread/thread_loop, `futex.rs`; fixture `threads.rs` |
| S2-03 signals | DONE (gaps in §7) | `signal.rs`: delivery on syscall return/fault, rt_sigreturn, masks, sigaltstack, SIGCHLD, EINTR; job control SIGSTOP/SIGCONT + wait4 WUNTRACED/WCONTINUED (D72); cross-process kill() (`sigbox.rs`, D28); async injection into threads spinning in guest code + thread-directed tgkill (D30); fs: rewrite (D31); interruptible wait (D32); interruptible pipe reads + SA_RESTART + ignored-signal discard (D35) |
| S2-04 clocks/timers | DONE | `timer.rs` (D29): alarm/setitimer/getitimer, timer_create/settime/gettime/getoverrun/delete, clock_nanosleep, system-wide CLOCK_MONOTONIC; mountinfo (cgroup2, devpts, sysfs, shm), cgroup v2 files, real /proc/meminfo (D37). cgroup limits: S4-01 |
| S3-01 pipes/poll/epoll | PARTIAL | pipes, poll/select, epoll, eventfd, timerfd, signalfd (polling readiness), mkfifo FIFOs (D36); inotify TODO |
| S3-02 sockets | DONE | `net.rs`: Winsock TCP/UDP/IPv6, host networking (§4 D21), bridge (D102), port registry (D105), DNS files (D22); synthesized NETLINK_ROUTE + SIOCGIF* (`netlink.rs`, D38); cross-process accept lock (D39) |
| S3-03 AF_UNIX + PTY | DONE (session 8) | `unix.rs` (D26), `tty.rs` (D27), software /dev/ptmx + /dev/pts (`pty.rs`, D90): python pty, tmux, script, stty |
| S4-01 resource limits | DONE (session 8) | job objects: `--memory/--cpus/--pids-limit`, real cgroup v2 files (D93, `.harness/notes/S4-01.md`) |
| S4-02 sandbox token | DONE (session 10) | `engine-vfs/src/sandbox.rs`: restricted low-integrity token, process mitigations, no child processes, scrubbed environment; `cli-runner/src/supervise.rs`: the unconfined outer `run`/`exec` (D113, D114). Not AppContainer (it blocks the loopback our bridge network is made of) |
| S4-03 brokered host I/O | DONE except quotas (session 10) | `engine-vfs/src/broker.rs`: bind mounts, fork children, host adapters, settings (D115). Sockets are opened inside the sandbox. tmpfs/disk quotas: not done |
| S5-01..03 Docker Engine API | DONE (session 9; gaps listed in the doc) | `winlinux-dockerd.exe`; details and limits: `docs/S5-docker-api.md` (`.harness/notes/S5-docker-api.md` is outdated). Real docker CLI + compose: exec, tty, cp, volumes, events, networks with DNS, `-p` (D96, D107) |
| seccomp | DONE (session 8) | `seccomp.rs` (D99): strict + cBPF filters |
| S2-01 full VMA + shared memory | DONE (d7afde4, 757a962) | MAP_SHARED via section views (anon, files, /dev/shm), fork-shared; memfd_create; /proc/self/maps; SysV shm (`sysvshm.rs`, D40); gaps in §4 D24 |
| S2-01 .. S6-03 (rest) | TODO | see `.harness/feature_list.json` + design doc §5 |

Verified real-world results so far:
- `winlinux pull alpine:3.20` (1 layer, 517 entries), `debian:bookworm-slim`
  (4226 entries, merged-/usr symlinks correct), `node:22-alpine` (4 layers,
  multi-layer merge OK) — all digests verified, `inspect-fs` output matches Linux.
- 7 overlay tests + 2 registry/inode unit tests + 1 abi test pass.
- **Stage 1 gate green** (`init.ps1 -Stage 1`, commit 9b96d9e): static musl fixtures
  (PIE + ET_EXEC), Alpine busybox (dynamic ld-musl): `ls -la /`, `sh -c` with
  redirects/arith/cd, cat, find, du, md5sum, date, uname, id, env,
  `readlink /proc/self/exe`; Debian bookworm (glibc 2.36 dynamic): `ls -la`, bash
  5.2 (loops, `[[ ]]`), perl, dpkg-query, sha256sum, stat, sort, grep, head, df,
  touch, mkdir -p, whoami, hostname, nproc, `/proc/cpuinfo`, `/proc/self/fd`.
- **Stage 3 fork gate green** (commit ac9a99c): shell pipelines on Alpine and
  Debian (`ls | head`, `cat | grep | cut`, `seq | xargs`, `$(...)`, `&`+`wait`,
  `kill -9 $$` => 137, `exec`, `yes | head` => SIGPIPE), `fork_pipe` fixture
  (raw fork+pipe+waitpid, copy-not-share memory, Rust `Command` via musl
  posix_spawn/CLONE_VM|CLONE_VFORK, stdin piping, exec failure, kill => signal 9).
  Cost ≈ 90 ms per fork+exec (new winlinux.exe + redb opens + memory copy).
- **node:22-alpine works** (commit a875e58): `node -e`, timers, promises,
  crypto, fs, worker_threads, `child_process.spawn/execSync` (SIGCHLD to libuv),
  `process.on('SIGUSR1')`. Gate `init.ps1 -Stage 3` covers it.
- **Networking works** (commit 1b58e0a): Alpine `nslookup`, `wget`,
  `apk update` / `apk add curl` + `curl https://...` (5–9 s); Debian
  `apt-get update` (11 s) + `apt-get install curl` (22 s for 28 pkgs, fork-bound),
  `getent`, `su nobody`; node `http` server reachable from Windows
  (`curl http://127.0.0.1:PORT` ≈ 3–4 ms/request); busybox `nc -lk -e` forking
  server (~85 ms/connection); python:3.12-alpine and python:3.12-slim: threads,
  subprocess, sqlite3, `urllib` HTTPS.
- **Shared memory works** (session 2, commits d7afde4 + 757a962): python
  `multiprocessing` Pool.map / Queue+Process / `mp.Value` with `get_lock()`
  across 3 processes (600 increments) / `shared_memory.SharedMemory` across
  processes; fixture `shm.rs` (anon MAP_SHARED + fork, file mapping coherent
  with pread/pwrite, /dev/shm file mapped by 2 processes + unlink while mapped,
  cross-process futex, memfd_create, poll while another thread reads a pipe).
- **AF_UNIX works** (commit 081d62c): fixture `unix.rs`; python socket API
  (socketpair stream/dgram, path + abstract listen/accept, SO_PEERCRED,
  `send_fds`/`recv_fds`, datagram `recvfrom` sender address, shutdown EOF,
  connect from a fork child); node `net` server/client on a path (libuv epoll);
  python asyncio unix server; `redis:7-alpine` with `--unixsocket`
  (daemonized) + `redis-cli -s` set/get/shutdown.
- **Timers + cross-process signals work** (session 3): fixture `timers.rs`;
  busybox `timeout 1 sleep 5` => 143 after 1 s, coreutils `timeout` => 124,
  shell `trap ... TERM` in another process runs, a process blocked in a pipe
  read dies of SIGTERM (143), python `signal.setitimer`/`signal.alarm`
  interrupting `time.sleep`, `os.kill(child, SIGUSR1)` runs the child's
  handler, `time.monotonic()` agrees between parent and subprocess.
- **Interactive shell verified by the user** (session 3 start, real console):
  `winlinux run alpine:3.20 sh` -> prompt, `ls`, `cd`, line editing; Ctrl-C at
  the prompt gives a new prompt (shell survives, like Linux), Ctrl-D exits.
  Cosmetic: after `^C` there is one extra blank line before the prompt (Linux
  shows `^C` then the prompt directly). Not investigated yet.
- **Go toolchain works** (session 3, part 2): golang:1.23-alpine `go build`
  (~27–30 s cold, ~13 concurrent compile processes) and the built binary
  (goroutine preemption via SIGURG, runtime.GC with spinning goroutines).
- **Async signals work** (session 3, part 2): SIGALRM interrupts a python
  loop with no syscalls; tgkill to a spinning thread runs the handler on that
  thread (fixture `timers.rs` §8); bash `trap h TERM; wait $child` runs the
  handler at once; Go toolchain no longer corrupts goroutine stacks (F27).
- **Stage 3 server images work** (session 4): `nginx:alpine` master + 2/8
  workers serving, `nginx -s reload`/`quit` (D39); `redis:7-alpine` BGSAVE of
  200k keys during writes, reload = all keys; **postgres:16-alpine**: initdb
  (100 conns / 128MB shared_buffers), postmaster, SQL over TCP and
  `/var/run/postgresql/.s.PGSQL.N`, smart shutdown on SIGTERM with every
  process gone (D40, D41) — this is the design doc's Stage 3 exit gate (gate
  step `s3-postgres`). Also `ip addr/route/link`, `ifconfig`, node
  `os.networkInterfaces()`, python `if_nameindex` (D38).
- **Session 8 sweep fixes**: ruby:3.3-alpine (D94: one `[stack]` maps line),
  elixir/erlang incl. `System.cmd` (D95 stale shared VMA, D97 inheritable
  SCM_RIGHTS handles), rust:1-alpine `cargo build` (D98 section-limited
  rewriter), archlinux `pacman -Sy && pacman -S which` (D99 seccomp). Full
  per-image results of the 22-image sweep: `.harness/sweep/REPORT.md` (taken
  BEFORE these fixes).
- Not working yet: see the §7 "Known gaps that WILL bite" list (/dev/ptmx,
  inotify, bind mounts, shared file offsets across fork, ...).

## 2a. Work in progress

**Session 10** (see §8): everything is committed on main (pushed up to 4428a95). Nothing is in progress.

**Session 9** (see §8): everything is committed and merged into main.

**Session 7** (see §8): F44 fixed (D70), fs: scratch slot saved in signal
frames (D71), job control (D72), EFAULT-safe host copies (D73); three Sonnet
worker streams merged: C-G5 fd identity across fork/SCM_RIGHTS (D74), writable
/dev (D75), rlimit enforcement (D76). Check the §8 session 7 entry for whether
the merged-tree gate was green and what is committed.

Session 5: all code up to 363a995 is committed; see the §8 entry.
**Session 6: four parallel fix streams, all merged into main** (subagents in
worktrees; Stage 3 gate on the final merged tree: ALL GREEN, 58 steps):
VFS D61-D64, memory/CPU D56-D60, process D51-D55, containment D65-D69.
Nothing is in progress. Open bug found on the way: F44 (FIFO open EINTR hang).
Earlier sessions: everything is committed (session 4 ends with the D40/D41 commit). (Session 1 left S2-01 uncommitted; session 2
finished, verified and committed it. Its design is now in §4 D24 and §5.)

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
* **D10** `CpuBackend::on_exec_mapping` takes `&GuestMemory` and returns
  `Result<(), String>` (the design doc's signature had neither).
* **D11** No vDSO is mapped (no AT_SYSINFO_EHDR). musl and glibc fall back to
  real syscalls for clock_gettime/gettimeofday/getcpu; fine for correctness,
  slower for time-heavy workloads. Add a tiny vDSO image when perf matters.
* **D12** (superseded by D24) `MAP_SHARED` file mappings used to be private copies.
* **D13** Stage-1 stubs (replace in their tickets): signals are recorded but
  never delivered (kill/tgkill to self with default action => exit 128+sig);
  futex WAIT returns EAGAIN (single thread); poll/select report every fd ready;
  pipe/socket/clone/fork/epoll => ENOSYS/EAFNOSUPPORT; F_SETLK always succeeds.
* **D14** Each `winlinux run` creates container id = hex timestamp, and deletes
  `containers/<id>` after exit unless `--keep` (docker `--rm` semantics).
* **D16** fork without a broker: the parent spawns `winlinux.exe __fork <h>`
  (current_exe) and streams a snapshot over an inherited anonymous pipe:
  mount args (store root, image, container id), process state, FD table
  (shared open files sent once; overlay files re-opened by path, pipes passed
  as inherited handle values, file offsets are copied not shared), ud2 sites,
  entry-stub page address (child allocates its stub page at the same address via
  `cpu::set_entry_stub_address`), regs (rax=0, newsp/SETTLS/CHILD_SETTID
  applied), XSAVE bytes, brk state, every VMA + its non-zero pages. Patched code
  is copied, never re-rewritten. Linux pid = Windows pid (init = 1).
  Exit status crosses the process boundary as the Windows exit code
  (`0x4000_0000|sig` = killed by signal; >= 0xC0000000 => SIGSEGV).
  CLONE_VM without CLONE_THREAD is treated as fork (vfork/posix_spawn work
  because the child only execs/exits). kill() only reaches our own children
  (never foreign Windows processes); every non-zero signal terminates them.
  The container init puts itself in a KILL_ON_JOB_CLOSE job object.
* **D17** Threads: one host OS thread per guest thread (1 MiB host stack); tids
  come from a counter starting at 1_000_000 (main thread tid = pid). SYS_exit of
  the main thread keeps the process alive until the last thread exits;
  exit_group from any thread with others alive calls `Process::hard_exit`
  (std::process::exit with docker/win code — container dir cleanup is skipped
  in that case). execve with several threads does NOT kill the other threads.
* **D18** Signals: process-directed pending set + per-thread mask/pending/
  altstack (thread_local). Delivered when the thread returns from a syscall or
  faults (Windows exception -> SIGSEGV/SIGILL/SIGFPE/SIGTRAP/SIGBUS with si_addr).
  Frame = kernel x86-64 rt_sigframe (pretcode, ucontext 304 B, siginfo 128 B,
  XSAVE copy as fpstate); rt_sigreturn restores regs/flags/mask/xsave. Blocking
  waits (poll/select/epoll, futex in 20 ms slices, nanosleep, pause,
  sigsuspend, sigtimedwait) return EINTR when a signal is pending; blocking
  pipe reads are not interrupted (= SA_RESTART behaviour). kill() to another
  process still TerminateProcess()es it (no cross-process handlers yet).
* **D19** (superseded by D26) socketpair(AF_UNIX) used to be two anonymous pipes.
* **D20** epoll is level-triggered (EPOLLET treated as LT), EPOLLONESHOT
  supported; readiness is computed by polling (1→10 ms backoff). Interest
  entries hold Weak<OpenFile> so closing the last fd drops them.
  epoll/eventfd fds are not inherited across fork (child sees them closed).
* **D21** Networking = host network stack (like `docker run --network host`):
  a guest bind/listen uses the host's ports directly; no network namespace, no
  NAT, no `-p` mapping yet (S5-03). Each Linux AF_INET/AF_INET6 socket is one
  Winsock socket kept permanently non-blocking; Linux blocking calls loop on
  WSAPoll (50 ms slices, checks pending signals -> EINTR, honours
  SO_RCVTIMEO/SO_SNDTIMEO). AF_INET6 sockets get IPV6_V6ONLY=0 (Linux default;
  Windows defaults to 1). sockaddr layout is identical except AF_INET6 = 10 vs
  23. Unknown socket options are accepted and ignored (`shortcut:` in net.rs).
  Loopback TCP connects disable SYN retransmission (SIO_TCP_INITIAL_RTO) so a
  closed port fails at once (Windows otherwise retries ~2 s).
  Sockets are inherited across fork with WSADuplicateSocketW(child pid)
  (snapshot tag 7). SIGPIPE is raised for send* without MSG_NOSIGNAL.
* **D22** Like Docker, the CLI writes `/etc/resolv.conf` (host DNS servers from
  GetNetworkParams; fallback 8.8.8.8/8.8.4.4), `/etc/hosts` (localhost +
  `127.0.1.1 <container id>`) and `/etc/hostname` into the container's upper
  layer at start (`Process::put_file`).
* **D23** Credentials (real/effective/saved uid+gid, groups) are tracked per
  process and inherited by fork, so privilege drops (apt's `_apt`, `su`) see
  the ids they set. Permission checks are NOT enforced on the overlay
  (`shortcut:` on Process::cred).
* **D24** Shared memory (S2-01): a MAP_SHARED mapping is a view of a Windows
  section object. Anonymous / `/dev/zero` = pagefile section
  (`shm.rs::anon_section`); host-backed overlay files = file section over the
  upper/lower data file (`shm.rs::file_section`). Views live in their own window
  `SHARED_BASE = 0x3000_0000_0000` (+1 TiB) at 64 KiB-aligned bases (a
  MapViewOfFileEx requirement; the file offset is rounded down to 64 KiB and the
  guest address is base + delta). `View.size` is the exact byte count, because
  Windows refuses a view larger than a file section; protections use
  `page_up(size)`. A file mapping stops at EOF. munmap of a shared VMA =
  VirtualProtect NOACCESS, and the view is unmapped once no VMA uses it.
  fork: the snapshot carries each view (base, size, offset, access) and its
  section handle, DuplicateHandle'd into the child; the child maps the same
  section at the same base, so both processes share pages.
  /dev/shm is a real directory of the overlay (mode 1777, created at container
  start); `vfs.rs` resolve redirects `/dev/shm/...` out of the virtual /dev.
  memfd_create = a file created in /dev/shm and unlinked at once (seals are
  accepted but not enforced). Cross-process futex: FUTEX_WAIT on a shared VMA
  without FUTEX_PRIVATE_FLAG polls the word every 2 ms (wakers in other
  processes cannot reach our in-process queue).
  Gaps (`shortcut:` in `sys.rs::mmap`): MAP_SHARED|MAP_FIXED, shared mappings
  of virtual files (/proc, /dev except zero) and past EOF fall back to a
  private copy; mremap growth of a shared mapping => ENOMEM; ftruncate that
  SHRINKS a mapped file fails with EIO (Windows ERROR_USER_MAPPED_FILE; Linux
  allows it). Growing a mapped file works.
* **D25** Guest pipes (pipe2, socketpair, the fork snapshot pipe) are
  overlapped *named* pipes (`\\.\pipe\winlinux-<pid>-<n>`, one instance,
  remote clients rejected), not CreatePipe anonymous pipes; see F20. Reads and
  writes go through `pipe::io` (OVERLAPPED + a per-thread event +
  GetOverlappedResult). Host std handles stay synchronous and use
  `pipe::read_std` / `write_std` (an OVERLAPPED on a sync *file* handle would
  pin the file offset).
* **D26** AF_UNIX (S3-03) is software, in `unix.rs`. There is no broker (D16),
  so the processes talk directly. Each connection is ONE duplex, overlapped,
  message-mode named pipe. Each pipe message = 32-byte header {kind
  (0 data / 1 hello / 2 eof), sender Windows pid, Linux pid, euid, egid,
  from_len, fds_len, 0} + sender sun_path + SCM_RIGHTS blob + data. So
  DGRAM/SEQPACKET boundaries, SCM_CREDENTIALS and passed fds travel with the
  data. Stream reads return at most one message (short reads); leftover bytes
  stay in `Rx.pending`. Stream writes are chunked at 212992 bytes. Pipe
  buffers are 256 KiB, so writes up to ~208 KiB do not block (like Linux).
  - Names: bind(path) creates an S_IFSOCK inode (mode 0777 & ~umask) whose
    `Data::Inline` is the pipe name `\\.\pipe\winlinux-u-<winpid>-<n>-t<type>`.
    connect resolves the path: missing => ENOENT, not a socket => ECONNREFUSED,
    type suffix mismatch => EPROTOTYPE, no server => ECONNREFUSED. Abstract
    names => `winlinux-a-<hostname>-<fnv64(name)>-t<type>`, reserved with
    FILE_FLAG_FIRST_PIPE_INSTANCE (second bind => EADDRINUSE). unlink of the
    path makes later connects fail (ENOENT); a fresh bind gets a new pipe name.
  - `Pump`: a listening (or bound DGRAM) socket's per-process thread keeps
    one pending server instance (ConnectNamedPipe), queues connected handles
    up to the backlog (1..128), or for DGRAM spawns a reader thread per
    sender connection that queues datagrams. Pumps start in listen()/bind();
    a process that inherits the socket (fork, SCM_RIGHTS) starts its own only
    on accept/recv/poll, so children that never accept do not steal
    connections. Stopped (200 ms tick) when the socket is dropped.
  - hello: connect() sends the client's creds, accept() sends the server's;
    readers consume hellos (also in poll, `drain_hello`) -> SO_PEERCRED.
  - SCM_RIGHTS: `fork::encode_file`/`decode_file` (shared with the fork
    snapshot) with a handle hook. The sender DuplicateHandle()s each handle
    into itself. The receiver OpenProcess(PROCESS_DUP_HANDLE, sender) and
    pulls it with DUPLICATE_CLOSE_SOURCE. Winsock sockets travel as raw
    handles (tag 8) here, via WSADuplicateSocketW (tag 7) on fork. Files are
    re-opened by path (offset copied, not shared). Shortcuts: if the sender
    exited before recvmsg, its fds are lost; fds that arrive via plain read()
    are dropped (their duplicates leak in the sender); MSG_CTRUNC closes the
    excess fds.
  - fork carries ty, names, backlog, conn handle (inherited), shut_wr,
    passcred, peer cred. Unread buffered bytes (`Rx.pending`) do not travel.
  - Gaps: nonblocking send when the peer's buffer is full still blocks;
    unbound listen() => EINVAL (no autobind); POLLOUT is always reported; a
    stream connect to a bound-but-not-listening socket succeeds when it is
    abstract (the reserved instance accepts it).
* **D27** Console tty (`tty.rs`, S3-03 part 1). When stdin or stdout is a
  Windows console, `Process::run` calls `tty::attach`. The guest termios lives
  in a named pagefile section `Local\winlinux-tty-<hostname>` shared by every
  process of the container (one tty, like the kernel's; the first process
  writes the Linux defaults and switches the console to UTF-8, CP 65001).
  TCGETS reads it. TCSETS stores it and applies console modes: ICANON ->
  ENABLE_LINE_INPUT, ECHO (only with ICANON; Windows cannot echo without
  line input) -> ENABLE_ECHO_INPUT, ISIG -> ENABLE_PROCESSED_INPUT, !ICANON ->
  ENABLE_VIRTUAL_TERMINAL_INPUT, output always VT processing, plus
  DISABLE_NEWLINE_AUTO_RETURN unless OPOST|ONLCR. Console reads: cooked mode
  CRLF -> LF and a line that is only ^D = EOF; ICRNL maps CR -> LF in raw
  mode; an empty read followed by a pending signal = EINTR (Ctrl-C), else EOF
  (Ctrl-Z). SetConsoleCtrlHandler turns Ctrl-C/Ctrl-Break into SIGINT/SIGQUIT
  for every winlinux process on the console (Linux sends it to the
  foreground pgrp only). A 250 ms thread raises SIGWINCH on resize. The CLI
  saves the console modes/code pages and restores them at exit (also on the
  exit_group hard-exit path). `/dev/pts/0` = the console (so ttyname/`tty`
  work; console stdio's /proc/self/fd link already pointed there).
  Gaps: VMIN/VTIME are ignored (reads return what the console has, >= 1
  byte); TIOCSPGRP/TIOCGPGRP are still fake (pgrp 1); no job control
  (SIGTSTP on ^Z).
  Verified in a real console (terminal tab): `stty -a`, `stty raw -echo
  -icanon` (output staircases = real !OPOST), `stty sane`, `tty` ->
  /dev/pts/0, `stty size`. NOT verified (needs a human at the keyboard):
  interactive line editing, arrow keys in raw mode, Ctrl-C -> SIGINT.
* **D28** Cross-process signals (`sigbox.rs`, S2-03 part). Every winlinux
  process (in `Process::run`, once per OS process) creates a mailbox: a named
  one-page pagefile section `Local\winlinux-sig-<container id>-<pid>` = {pending
  u64 bitmap, sender pid per signal} + an auto-reset named event
  `Local\winlinux-sigev-<container id>-<pid>`. kill/tkill/tgkill to another pid
  opens the section (missing => ESRCH; this is also the kill(pid, 0) check),
  ORs the bit, stores the sender pid and sets the event. The target's listener
  thread swaps the bitmap and `raise()`s each signal (si_pid = sender), so the
  normal delivery path runs guest handlers. SIGKILL = TerminateProcess
  (PROCESS_TERMINATE) after the mailbox check. Scoped by container id, so a
  container can never signal a foreign Windows process.
  Rules: the container's init (pid 1) drops signals whose action is SIG_DFL
  (Linux pid-namespace rule; `docker stop` relies on it). For a SIG_DFL signal
  whose default is fatal and that is not blocked by every thread
  (`Process::blocked_everywhere`, over the D30 thread registry), the
  listener waits 200 ms; if the bit is still pending (a thread stuck in guest
  code or an uninterruptible pipe read), it calls `hard_exit(Signal(sig))`.
  kill(pid<0) still reaches only our children (no process groups); kill(0) =
  self. A just-forked child without a mailbox yet falls back to
  `fork::kill_child` (TerminateProcess). Listener holds a Weak<Process> (F24).
* **D29** Timers (`timer.rs`, S2-04/S3-01). `timer::mono()` = QueryPerformanceCounter
  time since boot, used for CLOCK_MONOTONIC/BOOTTIME, futex/clock_nanosleep
  absolute deadlines, sysinfo uptime and /proc/uptime (it used to be
  per-process `start.elapsed()+1000 s`, so a forked child's clock went
  backwards relative to its parent). `Process::timers` holds ITIMER_REAL/
  VIRTUAL/PROF (keys -1/-2/-3; SIGALRM/SIGVTALRM/SIGPROF, si_code SI_KERNEL) and
  POSIX timers (ids >= 0, si_code SI_TIMER with si_timerid/si_overrun/si_value).
  One host thread per process (started on first arm) waits on a Condvar until
  the earliest deadline and raises process-directed signals; it holds only a
  Weak<Process>. POSIX timers are cleared on execve, itimers survive (Linux);
  neither is inherited by fork. timerfd = FileKind::TimerFd, expirations
  computed lazily from (next, interval) - no thread; read blocks in 10 ms
  slices (EINTR on signal); TFD_TIMER_ABSTIME converts via the clock's now.
  signalfd = FileKind::SignalFd(mask): read claims pending signals in the mask
  via `signal::take_bound` (signal.rs now keeps a thread-local pointer to the
  bound Process, not only its pending word); poll/epoll readiness =
  `signal::pending_in(mask)`. timerfd/signalfd are not inherited across fork
  (like eventfd). Shortcuts: ITIMER_VIRTUAL/PROF count wall time;
  SIGEV_THREAD_ID raises a process-directed signal; TFD_IOC_SET_TICKS and
  cancel-on-set are ignored.
* **D30** Async signal injection (S2-03 remainder). The design doc's plan
  (SuspendThread, build the rt_sigframe from a CONTEXT, SetThreadContext to the
  handler) was replaced by a simpler **RIP redirect**: `cpu::interrupt(thread,
  ctx)` suspends the thread and reads CONTEXT_CONTROL|INTEGER. If
  `ctx.in_guest` is set and RIP is not in a MEM_IMAGE region (`is_host_code`,
  VirtualQuery), it stores the guest RIP and R11 in the ThreadCtx, sets RIP =
  `winlinux_async_entry` and R11 = ctx, and resumes. That asm saves all other
  GPRs + rflags + XSAVE exactly like a syscall entry and exits to the host with
  `STOP_ASYNC` (=> `CpuStopReason::Interrupted`). The host loop then runs the
  normal `deliver_pending` path, so frame building is shared with syscall-return
  delivery. Results: `Kick::Armed` (redirected), `InHost` (thread is in a
  syscall or host code: the syscall-return path will deliver), `Retry` (RIP in
  a stub/trampoline window or the context read failed). Why not TF/single-step
  or an exception: every Windows user exception is dispatched on the *current
  (guest) stack* (F27), which corrupts Go goroutine stacks.
  Signal state is now per thread: `thread_local TSIG: Arc<ThreadSig{pending,
  mask}>`; `Process::gthreads: Mutex<BTreeMap<tid, GThread{handle, ctx,
  sig}>>` registers every guest thread (main included; `thread_loop` guard
  unregisters before ctx is freed; exec updates the ctx pointer).
  `Process::raise(sig)` = set the process pending bit + `kick(sig, None)`:
  up to 50 passes, each interrupting every registered thread other than the
  caller that does not block `sig`; stops at the first `Armed`, when the
  signal is no longer pending, or when no thread said `Retry` (else sleep
  1 ms). `raise_tid(tid, sig)` (tkill/tgkill to an own thread) targets that
  thread's ThreadSig. `blocked_everywhere(sig)` replaces `main_mask` (D28).
  Shortcut: kick retries up to 50 x 1 ms, then gives up (the signal stays
  pending for the next syscall return).
* **D31** `fs:` instruction rewriting (F27 consequence). Every guest
  instruction with an FS memory operand is rewritten at load time, like a
  syscall site, into a stub that does not use the stack or change flags:
  `mov gs:[scratch], rT; mov rT, gs:[fs_slot]; [lea rT, [rT+base]]; <op with
  the fs: operand turned into [rT+idx*s+disp]>; mov rT, gs:[scratch]`. rT is a
  register the instruction does not use (R11, R10, R9, ... order). moffs forms
  (`mov rax, fs:[imm]`) are converted to ModRM form. The thread's FS base lives
  in TEB TLS slot **62** and the scratch in slot **63** (`reserve_slot`
  TlsAllocs up to that index at startup and asserts it got it). Fixed indices
  matter: fork children copy the already-patched code bytes, so the slot
  displacements baked into stubs must be the same in every winlinux process
  (with TlsAlloc'd indices a fork child crashed in host code). `run()`
  `TlsSetValue(fs_index, fs_base)` before entering guest code. Sites that cannot
  be expanded (rip-relative or VSIB fs: operands, branch-target conflicts,
  stub space) stay unpatched and still go through the VEH FS repair.
  `RewriteStats.fs_patched/fs_sites` count them. Cost: ~2.8x on a tight loop
  that only does fs: loads (3e9 iterations 0.76 s -> 2.1 s); real programs touch
  fs: rarely (TLS, stack canary), no measurable change seen in the gate.
* **D32** wait4/waitid (`fork::wait(p, pid, nohang, nowait)`): waits in 50 ms
  `WaitForMultipleObjects` slices and returns EINTR when a signal is pending
  (bash `trap ... TERM; wait $child` works); waitid honours WNOWAIT (peek with
  `try_wait`, keep the child). Go calls waitid(WNOWAIT) then wait4 (F28).
* **D33** `engine-vfs/src/gate.rs`: named mutex `Local\winlinux-db-<fnv64 of
  canonical db path>` around every transaction of a writable layer (reads,
  writes, open + root-inode write). Recursive per thread (a write closure may
  call read helpers), abandoned mutex = holder died, carry on. Lower (image)
  layers are immutable and ungated. Cost: lookups of all processes of a
  container are serialized (microseconds each). Measured A/B vs b09aa5b:
  debian `ls /` unchanged (~310–330 ms both; F11's 0.2 s is older drift),
  `find /usr | wc -l` ~5–8% slower (~530 -> ~570 ms).
* **D34** EPOLLET emulation (`events.rs`): each interest remembers the bits it
  last reported (`last`) and the file's EAGAIN counter (`seen`). An ET bit fires
  when it newly becomes ready, or again after any read/write/recv/send/accept/
  connect on that file returned EAGAIN/EINPROGRESS (`OpenFile::eagain`, bumped
  in `sys::dispatch`): ET users only wait after draining to EAGAIN, so no
  wakeup is lost. Fixture `timers.rs` §9.
* **D35** Interruptible pipe reads + SA_RESTART (session 4). `pipe::io_intr`:
  an overlapped read waits in 20 ms slices; when `signal::interrupted()` it
  `CancelIoEx`es the read (completed-anyway data is still returned), mapped to
  EINTR. Writes are NOT interruptible (a cancelled named-pipe write's partial
  count is unreliable). SA_RESTART: when a syscall returns -EINTR the run loop
  calls `signal::set_restart(nr, args)`; if the handler being delivered has
  SA_RESTART and nr is one Linux restarts (read/write/ioctl/pread/pwrite/readv/
  writev/sendfile/accept/sendto/recvfrom/sendmsg/recvmsg/wait4/waitid/flock/
  fcntl F_SETLKW/accept4/preadv/pwritev, futex WAIT/WAIT_BITSET without a
  timeout), the frame's `uc_flags` gets bit 63 + nr<<32. rt_sigreturn of such a
  frame returns `Flow::Restart(nr)` and the run loop re-dispatches the syscall
  with the restored registers (no asm, no rip rewind). Ignored signals (SIG_IGN,
  or SIG_DFL of SIGCHLD/SIGCONT/SIGURG/SIGWINCH) are discarded at generation
  unless the target blocks them (`Process::discards`), so they never cause EINTR
  (before: any SIGCHLD interrupted blocking calls). Fixture `restart.rs`.
* **D36** FIFOs (mkfifo/mknod). mknod(at) creates S_IFIFO inodes whose
  `Data::Inline` is a pipe name `\\.\pipe\winlinux-f-<pid>-<n>`. Open O_RDONLY =
  CreateNamedPipe (unlimited instances, inbound, overlapped) + ConnectNamedPipe
  waited interruptibly (blocks until a writer, like Linux). O_WRONLY = CreateFile
  client in a 5 ms retry loop until a reader exists (O_NONBLOCK => ENXIO, signal
  => EINTR). O_RDWR = reader without waiting. The opened fd is a normal
  `FileKind::Pipe`. Shortcuts: one writer per reader open at a time (Linux merges
  concurrent writers), O_RDWR cannot write, FIFOs that come from image layers
  (no inline name) => ENXIO. mknod S_IFREG/S_IFSOCK create inodes; S_IFCHR/BLK
  => EPERM.
* **D37** Process table (`proctab.rs`). Named section
  `Local\winlinux-procs-<container id>`, 1024 slots x 512 B, all-atomic fields
  {pid (0 free), winpid, ppid, pgid, sid, euid, egid, threads, start_ns, comm[16],
  cmdline[432]}. `register` in `Process::run` (once per OS process: claims a free
  or dead slot by CAS, inherits pgid/sid from the parent's row; init = 1/1),
  `update` on exec/prctl(PR_SET_NAME)/setuid. Liveness = OpenProcess(winpid) +
  WaitForSingleObject(0); dead rows are freed lazily by readers (no zombies).
  Backs: /proc listing of pids, /proc/<pid>/{stat,status,cmdline,comm,cgroup}
  for other processes (self keeps the full set), `ps`/`pgrep`; setpgid (self or
  child, same session, not a session leader), getpgrp/getpgid/setsid/getsid;
  kill(0)=own group, kill(-1)=all but init and self, kill(-N)=group N (each via
  sigbox); TIOCSPGRP/TIOCGPGRP store the foreground group in the tty page
  (offset 2048) and Ctrl-C/Ctrl-Break only signal that group (0 = unset = all).
  kill() to self from init is dropped unless handled or blocked (pid-ns rule).
  /proc/self/stat|status now real (pid, ppid, pgid, sid, threads, utime/stime via
  GetProcessTimes, starttime, vsize); /proc/meminfo = GlobalMemoryStatusEx;
  /proc/loadavg; mountinfo/mounts list /, /proc, /dev, /dev/pts, /sys,
  /sys/fs/cgroup (cgroup2), /dev/shm.
* **D38** Netlink (`netlink.rs`). AF_NETLINK/NETLINK_ROUTE sockets are a
  `FileKind::Netlink` message queue answered in-process: RTM_GETLINK/GETADDR/
  GETROUTE dumps synthesized from GetAdaptersAddresses (lo = index 1, then each
  up non-loopback adapter as eth0.., index 2..; first IPv4 gateway = default
  route), packed into <=3800-byte datagrams ending in NLMSG_DONE; other requests
  get NLMSG_ERROR (EPERM for changes). Same data backs SIOCGIF* ioctls on any
  socket and /proc/net/{dev,route,if_inet6}. Shortcuts: no multicast/change
  notifications, no RTM_NEW*/DEL*, counters are 0, netlink fds are not
  inherited across fork.
* **D39** Cross-process accept lock (F: nginx stuck worker). Several processes
  sharing one nonblocking listening socket all wake from epoll; Winsock
  `accept()` on the losers BLOCKS despite FIONBIO (found with
  `scripts/stackscan.ps1`: worker inside ws2_32 accept). Fix: each Sock lazily
  opens a named mutex `Local\winlinux-acc-<fnv64(getsockname bytes)>`; accept
  takes it, does a zero-timeout poll and returns EAGAIN if nothing is pending,
  else accepts. 15/15 nginx quit runs OK, 100/100 concurrent requests. Also:
  FIOASYNC accepted (no SIGIO delivery), F_SETOWN/F_GETOWN no-ops.
* **D40** SysV shm (`sysvshm.rs`) for postgres: segment table in
  `Local\winlinux-sysvshm-<cid>` (128 slots, slot 0 = id generation), pages in
  `Local\winlinux-sysv-<cid>-<id>` sections; shmat maps via
  `GuestMemory::map_shared` (fork-shared like D24); IPC_STAT/SET/RMID/INFO,
  SHM_INFO/STAT/LOCK/UNLOCK. Shortcuts: a segment lives while any process holds
  a handle (creator until exit, every attach), nattch counts shmat/shmdt only,
  shmat ignores the requested address. fallocate(mode 0) extends the file,
  KEEP_SIZE is a no-op, punch/zero-range EOPNOTSUPP (postgres posix DSM needs
  it). Files a process creates are owned by its euid/egid (`Process::create`);
  before, everything was root-owned and postgres refused its data dir.
* **D41** epoll/eventfd/signalfd/timerfd are now inherited across fork as
  copies (epoll interest list re-resolved by fd number in the child's table;
  eventfd count and signalfd mask copied; timerfd arrives disarmed). Needed
  because the fd numbers must stay taken: postgres' child created its own
  epoll on the free fd 8 and then ClosePostmasterPorts closed "the postmaster's"
  fd 8, giving `epoll_wait() failed: Bad file descriptor` once a second.
  Shortcut: copies, not shared objects.
* **D42** Shared file offsets (`fpos.rs`). `OpenFile::pos` is a `Pos`: a local
  value until the description is first sent to another process (fork or
  SCM_RIGHTS) for a regular host file; `share()` then moves it into an 8-byte
  unnamed pagefile section guarded by an unnamed kernel mutex (abandoned-safe),
  and both handles travel with the description (fork.rs kind 0 carries them).
  `pos.lock()` keeps the `Mutex` call shape; the guard loads the shared value
  under the mutex and stores it back on drop, so reads/writes/lseek of all
  processes serialize like Linux's f_pos_lock. Gate `s3-shared-offset`.
* **D15** /proc/self/fd/N is a special `FdLink` node: readlink gives the path,
  open() shares the fd's open file description (Linux reopens; fine for stdio).

* **D43** Advisory locks (`locks.rs`, 0c936f5): POSIX (F_SETLK/W, F_GETLK),
  OFD (F_OFD_*) and flock in one cross-process table in
  `Local\winlinux-locks-<cid>` guarded by `Local\winlinux-locks-m-<cid>`
  (1024 locks, 2048 holders, 256 waiters). Owner rules as Linux: POSIX = per
  process (released when ANY fd of the file closes, and at exit = liveness of
  the owner winpid), OFD/flock = per open description (`OpenFile.lock: Desc`;
  released when the last holder of the description closes; fork and
  SCM_RIGHTS register the receiver as a holder). EDEADLK detection for POSIX
  (depth 16). Waiters sleep on a per-thread named event, 50 ms cap, EINTR on
  signals. F_GETLK reports the Linux pid (init = 1). Key = `st_ino`, which
  changes at copy-up (C-G7): a lock taken before a file's first write and one
  after do not see each other; fix with the stable inode id. Fixture
  `locks.rs`, gate `s3-locks-fixture`. fsync/fdatasync = FlushFileBuffers on
  writable host files (O_RDONLY fds are skipped: postgres fsyncs those; C-G14).
* **D44** Small Linux-compatible answers (session 5): sched_* (policy 0/3/5
  only, FIFO/RR = EPERM like an unprivileged container, priority max 99);
  mount/umount2/pivot_root/unshare/setns = EPERM (Docker's seccomp answer, not
  ENOSYS); F_SETPIPE_SZ/F_GETPIPE_SZ (rounded to a power of two, 1 MiB cap,
  the real buffer stays 64 KiB); PR_SET/GET_PDEATHSIG (a watcher thread waits
  on the parent's process handle and signals us, not inherited by fork).
* **D45** I/O "wave 0" from `docs/research/A-io-ipc.md`: select/pselect6
  clear every set when n > 0; pselect6/ppoll/epoll_pwait/epoll_pwait2 apply
  the sigmask for the call (restored via set_suspend_restore on EINTR so the
  handler runs with the old mask); poll nfds limit 1<<20; epoll_ctl ADD of a
  regular file/dir = EPERM; epoll ONESHOT disarms after firing, ready list
  rotates (no starvation); eventfd blocking read is EINTR-able; sendfile
  advances the input only by what was written (nonblocking sockets);
  readv/writev do one gathered syscall (one UDP datagram per sendmsg); UDP
  sockets disable SIO_UDP_CONNRESET; recv after SHUT_RD = 0; MSG_WAITALL
  loops; AF_UNIX recv is interruptible; empty STREAM send sends nothing.
* **D46** Nonblocking and interruptible pipe writes (`pipe.rs` write_quota /
  write_nonblock, A-G3/A4/A5/A-G4). `NtQueryInformationFile(
  FilePipeLocalInformation)` on the write end gives `WriteQuotaAvailable`
  (free bytes; NamedPipeState 4 = reader gone). Pitfall F35: a pending read
  lowers the quota by its size, so pipe reads are capped at 32 KiB per call.
  O_NONBLOCK: write what fits (<= 4096 bytes: all or nothing), else EAGAIN;
  the write itself is "WriteFile, CancelIoEx if it pends" (a pending write is
  cancelled with 0 bytes copied, F35), so stale quota never blocks. Blocking
  writes first fill the free part, then wait cancellably: a signal returns the
  partial count or EINTR. AF_UNIX nonblocking send uses the same path with
  whole frames. poll POLLOUT on a pipe write end = quota >= 4096, POLLERR
  when the reader is gone. Shortcut: two readers blocked at once can make an
  empty pipe look full to poll (no POLLOUT) until A1 wait objects.
* **D47** O_APPEND (C-G4): host-file appends use `seek_write(buf, u64::MAX)`
  = NtWriteFile ByteOffset -1 = FILE_WRITE_TO_END_OF_FILE, atomic across
  processes; pwrite on an O_APPEND fd appends too (Linux behaviour).
* **D48** Capabilities model (`Cred.caps: Caps`, EF-G13/G14): eff/perm/inh,
  bounding set, keepcaps, no_new_privs; root starts with Docker's default set
  (0xa80425fb), carried across fork. setuid rules of capabilities(7) (leaving
  uid 0 clears perm unless keepcaps; euid 0->n clears eff, n->0 restores it);
  execve: root gets inh|bnd, others nothing (no file caps yet). capget honours
  the header version (v1 = 12 bytes; was a 12-byte guest overflow), unknown
  version writes 0x20080522 back + EINVAL (0 with data == NULL, libcap's
  probe); capset enforces the subset rules. prctl CAPBSET_READ/DROP, KEEPCAPS,
  NO_NEW_PRIVS get/set, GET_SECCOMP 0, TIMERSLACK, CAP_AMBIENT (empty).
  Nothing enforces caps yet (C1).
* **D49** execve kills the other threads first (B-G2, Linux de_thread):
  `Process.epoch` is bumped; threads of an older epoch see `signal_pending()`
  (blocking syscalls return EINTR), are kicked out of guest code with
  `cpu::interrupt`, and end at the top of the run loop without running guest
  code or writing clear_child_tid. exec waits up to 2 s for `threads == 1`
  before unmapping. The exec'ing thread becomes the leader (tid = pid). A
  zapped main thread parks in `run()` like after SYS_exit.
* **D50** Signal details: thread-directed signals (tgkill/tkill/raise) carry
  SI_TKILL (-6) + si_pid = tgid (glibc pthread_cancel and SIGSETXID check
  this; multi-threaded glibc setuid() now completes), SIGPIPE stays SI_USER;
  SIGCHLD is always generated (blocked SIGCHLD reaches sigtimedwait/signalfd:
  tini reaps at once). fork snapshots memory under the GuestMemory lock
  (`mem.frozen`, B-G3) so another thread's munmap/mprotect cannot fault the
  copy; threads still running guest code can tear it (D8).

* **D51** Child table (B-G7/B-G5/B-G6, b76feed range): `fork::Children` =
  `Mutex<BTreeMap<pid, Arc<Child>>>` + Condvar; `Child` owns its process handle
  (closed when the last Arc drops, so a waiter never sees a reused value), the
  exit code (OnceLock) and a pgid cache. One watcher thread per child records the
  code under the lock and notifies; SIGCHLD = SIG_IGN or SA_NOCLDWAIT auto-reaps
  (wait then ECHILD). wait sleeps on the condvar in 50 ms slices (EINTR-able),
  no 64-child limit. Selectors Any/Pid/Pgrp (pid 0 / < -1 via proctab pgid);
  unknown wait4 options EINVAL; waitid P_PGID, requires WEXITED|WSTOPPED|WCONTINUED.
  Left: rusage zero, no WUNTRACED/WCONTINUED, no reparenting, no zombie rows.
* **D52** Futex: waiters carry the key of the queue they sit in (requeue updates
  it; timeout/EINTR dequeues from the current queue, a racing wake wins).
  FUTEX_WAKE_OP, LOCK_PI/LOCK_PI2/TRYLOCK_PI/UNLOCK_PI (Linux TID-word rules,
  FUTEX_WAITERS, OWNER_DIED kept, EDEADLK/EPERM/ESRCH), WAIT_REQUEUE_PI and
  CMP_REQUEUE_PI (as "wake n, each contends"). No priority boosting, no robust
  list walk at thread exit (B-G22); owners in other processes are polled 2 ms.
* **D53** `Process::exit_now` drops the fd table (try_lock, gives up after
  ~100 ms) before `hard_exit` on exit_group-with-threads and fatal signals:
  sockets close gracefully (FIN, unread data delivered) instead of RST (F37).
* **D54** fork pre-publishes the child's sigbox mailbox (`sigbox::precreate`,
  handles moved into the child) and its proctab row (`proctab::register_child`);
  the child adopts both, so a signal or setpgid right after fork works.
* **D55** init (pid 1) ignores SIGKILL/SIGSTOP sent from inside the container
  (F38); PR_SET_NAME names the calling thread (process comm follows the main
  thread only; no /proc/<pid>/task/<tid>/comm yet).

* **D56** Async kicks never stop a thread inside rewriter stubs (B-G4/D-G24):
  `cpu::interrupt` returns Kick::Retry when RIP is in `[syscall stubs]` or the
  entry-stub page; stub ranges are a lock-free 4096-slot table (the suspended
  target may hold any lock) fed by `GuestMemory::protect` when a `cpu::STUB_VMA`
  VMA becomes executable (covers fork children) and cleared on unmap. Without
  it ~10/3000 tgkills into fs:-heavy code corrupted a register (fixture
  `sigstress.rs`, gate `s2-sigstress-fixture`). Left: a synchronous fault on
  the memory operand inside an fs: stub whose handler returns can still clobber
  the scratch register (signal frame should save the TEB scratch slot).
* **D57** madvise (D-G3): DONTNEED/FREE decommit+recommit private anon memory
  with the VMA's protection (1 GiB in ~7 ms, no page touched); private file
  pages are re-read through `Vma.backing` (set for host files in mmap);
  executable / unknown-backing file pages keep their bytes (re-reading would
  undo the syscall rewrite); shared mappings keep contents; partial ranges
  ENOMEM; REMOVE EINVAL; unknown advice EINVAL. Left: backing lost after fork
  or mremap; WIPEONFORK/DONTFORK accepted but not honoured.
* **D58** mprotect(PROT_EXEC) policy (D-G4/5/9): sweep only private,
  not-yet-executable file-backed, `[image]` or ELF-headed anonymous pieces;
  never JIT, stack, heap or shared memory; executable pages are never made RW
  (no X-strip race). Protection is applied per VMA (Windows first, then
  metadata) for mixed shared/private ranges; ENOMEM if not fully mapped.
  Left: mmap(MAP_SHARED|PROT_EXEC) still sweeps at mmap time (D-G18).
* **D59** mincore (committed = resident), mlock/munlock/mlock2/mlockall/
  munlockall (validate + ENOMEM, no VirtualLock), msync (FlushViewOfFile;
  MS_SYNC does not FlushFileBuffers yet). Fixture `memadv.rs`, gate
  `s3-memadv-fixture`.
* **D60** Fault-tolerant host copies (D-G13): `cpu::copy_guest` is an asm
  `rep movsb` with a VEH fix-up (checked first) that returns failure on an
  access violation; `guest::{read, write, read_val, cstr}` use it and return
  EFAULT. A thread munmapping a page during 20000 `access()` calls crashed the
  old build every time. Left: `slice`/`slice_mut` borrows (~135 call sites).

* **D61** One transaction per overlay mutation (C-G1/2/3): create, remove,
  rename, link and set_meta do lookups and copy-ups first, then apply all
  changes in ONE upper write transaction that re-checks the upper dirents it
  relies on (`unchanged`); a change aborts with RETRY and `optimistic` re-runs
  the operation (max 1000 tries, then EIO). errno travels out of the write
  closure as a private `Errno` error. Racing O_EXCL/mkdir: one winner;
  rename-over replaces atomically (readers never see ENOENT); rename onto a
  hard link of the same inode is a no-op; concurrent chmod+chown both land.
  `Layer::lookup_inode` reads dirent + inode in one read transaction (F40).
  openat retries on EEXIST without O_EXCL (F41). Tests in
  `engine-vfs/tests/overlay_tests.rs`, gate `s3-fs-races` (`scripts/fs-races.sh`).
  Left: a racing rename of an ancestor directory is not detected.
* **D62** Metadata-only copy-up: a copied-up file keeps `Data::Blob` until the
  first write-open (`open_node` copies when `write && data != Upper`); the
  data copy runs outside the gate into `upper/<ino>.<pid>.<seq>.tmp` and the
  winner publishes it in a transaction (loser deletes its copy).
* **D63** Inode format v2 (`origin`, atime, ctime with ns); v1 records still
  decode (times = mtime). st_ino = origin if set, else (layer<<48)^ino, so it
  survives copy-up (the locks.rs key is now stable). Upper data files take size
  and mtime from NTFS LastWriteTime, ctime = max(that, record), atime >= mtime;
  parent dir mtime/ctime and object ctime update inside the mutation's
  transaction; utimes on upper data sets LastWriteTime. Gate `s3-fs-ino-times`.
  Upper layers written by this build cannot be read by older binaries.
  Left: statx btime = mtime; utimensat ignores atime; lower hard links split at
  copy-up and can share an st_ino.
* **D64** Upper layer DB opened FILE_FLAG_WRITE_THROUGH (`WriteThrough`
  backend in layer.rs) with redb's sync_data a no-op: redb 5 refuses
  Durability::None in multi-process mode (F42). 4.9 -> 0.8 ms/commit; 2000
  creates 13.3 -> ~5 s; `tar x` of 1465 entries 40 -> 25 s. Not verified: crash
  recovery mid-`tar x`; whether cached write-through requests FUA on disks
  with volatile caches.
* **D65** `docker run` config (`cli-runner/src/runcfg.rs`): moby's
  Entrypoint/Cmd merge (`--entrypoint` one word, replaces image Entrypoint and
  drops image Cmd); env = default PATH, HOSTNAME, TERM only with -t, then image
  Env and -e deduplicated by key (last value wins, `-e KEY` takes the host
  value or removes it); HOME from passwd else /; User/--user resolved like
  runc against the image's /etc/passwd and /etc/group (supplementary groups
  only when no group given; primary gid included - unverified against a real
  Docker); -w/WorkingDir created if missing; exit 125/126/127 like Docker;
  flags -t/-i. Gates `ef-runcfg-user`, `ef-runcfg-env`.
  Left: --env-file, --group-add, /.dockerenv, -t does not gate console attach.
* **D66** rlimits (`rlimit.rs`): Docker-host defaults (NOFILE 1048576,
  STACK 8M/unlimited, MEMLOCK 8M, ...), get/setrlimit + prlimit64 (self only;
  other live pid EPERM), soft <= hard, raising hard needs CAP_SYS_RESOURCE,
  carried by fork, kept by exec; NOFILE enforced in the fd table and dup2;
  /proc/self/limits. Only NOFILE is enforced. Gate `ef-rlimit`.
* **D67** getrusage/times/sysinfo (`rusage.rs`): GetProcessTimes/
  GetThreadTimes + K32GetProcessMemoryInfo; RUSAGE_CHILDREN accumulated at
  reap (`rusage::reaped` in `fork::wait`), wait4 fills its rusage; sysinfo
  shares /proc/meminfo's and /proc/uptime's sources. Gate `ef-rusage`.
* **D68** /proc (`procfs.rs`): statm; real rss and Vm* in stat/status;
  Groups, Cap* and NoNewPrivs from the caller's credentials (other pids
  inferred from euid); /proc/cgroups; read-only /proc/sys table (~50 keys;
  overcommit_memory=1 to quiet redis, max_map_count=262144); /proc/net/
  {tcp,tcp6,udp,udp6} = this container's sockets from GetExtendedTcp/UdpTable
  (inode 0; unix header only); cpuinfo from CPUID (+registry MHz, cache
  topology); /proc/stat per-CPU from NtQuerySystemInformation, correct btime;
  /proc/self/environ = last exec's envp (carried by fork). Gate `ef-procfs`.
* **D69** /dev/tty: without a console (std handles), open = ENXIO and
  /dev/console, /dev/pts/0 do not exist (like `docker run` without -t);
  tty_nr/tpgid only with a console. Gate `ef-dev-tty`. Left: writable /dev.

* **D70** (F44 fix) The child watcher raises SIGCHLD *before* waking wait4
  (Linux: SIGCHLD is queued before the zombie is waitable). Before, under load
  the SIGCHLD of an already-reaped child landed during the parent's next
  blocking call (ash's FIFO open -> EINTR -> the reader waited forever).
  open/openat/openat2 are SA_RESTART-restartable (FIFO opens: ERESTARTSYS).
  Check: `children.rs` sigchld_before_reap (8 spinning threads preempt the
  reaper; old build fails 3/3), `s3-fifo` 15/15 under 8 CPU burners.
* **D71** Signal frames save the TEB `fs:`-stub scratch slot (D31) in
  `uc_mcontext.__reserved1[0]`; rt_sigreturn restores it (`cpu::scratch_get/
  scratch_set`). A synchronous fault on the memory operand inside an fs: stub
  whose handler returns no longer clobbers the stub's temp register (fixture
  `sigstress.rs` sync_fault_in_stub; old build: r11 = 0xdead).
* **D72** Job control (`signal.rs` `Stop`, `job_generate`, `do_stop`,
  `stop_point`, `stopped_for`). A stop signal with SIG_DFL (SIGSTOP always;
  TSTP/TTIN/TTOU without handler) stops the process: the delivering thread
  sets `stop.sig`, publishes the event in its proctab row (`Slot::job` =
  seq<<16|kind<<8|sig, /proc state `T`), sends the parent SIGCHLD with
  CLD_STOPPED via the sigbox (mailbox now carries `code` = si_code<<16|status;
  the parent drops it under SA_NOCLDSTOP and wakes its wait4 at once), kicks
  every other guest thread (up to 50 x 1 ms Retry) and parks. Threads park in
  `stop_point` at the start of `deliver_pending` (syscall return, async kick,
  fault). SIGCONT acts at *generation* (raise/raise_tid): clears pending stop
  signals, resumes, publishes JOB_CONTINUED and sends CLD_CONTINUED; a new
  stop signal clears a pending SIGCONT. wait4 WUNTRACED|WCONTINUED and waitid
  WSTOPPED|WCONTINUED read the child's row and report each event once
  (`Child::job_seen`): status sig<<8|0x7f / 0xffff, waitid CLD_STOPPED(5) /
  CLD_CONTINUED(6). A syscall that returned EINTR only because of default stop
  signals is redone after SIGCONT (`stopped_for` in the thread loop), like
  Linux. Fatal signals sent to a stopped process wait for SIGCONT (sigbox's
  200 ms kill fallback skips stopped processes). init (pid 1) ignores stop
  signals. Fixture `jobctl.rs`, gates `s3-jobctl-fixture`, `s3-stop-term-cont`.
  Left: relative timeouts (nanosleep/poll) restart in full after SIGCONT
  (Linux: remaining time); a thread the kick cannot reach within ~50 ms keeps
  running guest code until its next syscall; no orphaned-pgrp rule for
  TSTP/TTIN/TTOU; console Ctrl-Z does not send SIGTSTP; no /proc state for
  threads.
* **D73** Host code never dereferences guest memory through `slice`/`slice_mut`
  borrows any more (D60 leftover). `OpenFile::direct_io(write)`: host files,
  pipes, sockets, Empty, /dev/null (and writes to stdio/tty/zero/random/full)
  pass guest memory straight to ReadFile/WriteFile/Winsock, which probe the
  buffer and fail cleanly; every other kind (/proc Mem files, /dev/zero and
  random reads, console input fix-up, AF_UNIX framing, netlink, eventfd...)
  goes through `guest::fill`/`drain` (bounce buffer <= 16 MiB, copied with the
  fault-tolerant `copy_guest`). getdents64, getrandom, mmap file population,
  sockaddr/cmsg/setsockopt parsing, netlink and AF_UNIX send/recv use copies.
  `memadv.rs` unmap race now also races pread(/proc/self/status), getrandom
  and getdents64 (old build: host access violation 2/3 runs; new 5/5 OK).
  Remaining `slice_mut` uses only probe (no dereference) or hand memory to the OS.
* **D74** (C-G5, worker stream) Regular-file descriptions cross fork and
  SCM_RIGHTS as a *duplicated host handle* plus metadata (path comps, node
  layer/ino/inode, is_host, shared offset cell, OFD lock description), not a
  re-open by path: memfd, mkstemp+unlink, renamed and deleted-but-open files
  stay the same file; no extra copy-up for an O_WRONLY lower file.
  `readlink /proc/self/fd/N` (and maps) show ` (deleted)` when the path no
  longer resolves to the same (layer, ino). Fixture `fdident.rs`, gates
  `s3-fdident-fixture`, `s3-python-memfd-fork`. Left: directory fds are still
  re-opened by path (renamed dir -> old path / dropped); a handle that cannot
  be duplicated (SCM_RIGHTS sender already exited) falls back to the path.
* **D75** (worker stream) Writable /dev like Docker's tmpfs: /dev is the
  container overlay's real directory; only the synthetic names (null zero full
  random urandom tty console stdin stdout stderr fd pts) are mount points
  (`Vfs::is_mount` matches `[dev, name]`); `Overlay::resolve` now checks
  `is_mount` *before* looking a component up, so a mount point need not exist
  in the image (also fixes "/proc, /sys need the image's directories") and
  wins over an image file of the same name. readdir of /dev merges the
  synthetic entries; creating over one gives EEXIST (`new_parent_of` in
  sys.rs). /dev/shm is now just a real directory (the `dev_real` hack is
  gone). busybox syslogd binds /dev/log and `logger` reaches it. Gates
  `s3-dev-writable`, `s3-dev-syslog`. Left: `rm /dev/null` (synthetic) is
  EPERM; mknod of char/block devices EPERM; no /dev/ptmx, /dev/mqueue.
* **D76** (worker stream) rlimit enforcement (`rlimit.rs`, `mem.rs`):
  FSIZE (write/pwrite/writev/sendfile to regular files write what fits, else
  SIGXFSZ + EFBIG; truncate/ftruncate/fallocate EFBIG + SIGXFSZ), AS and DATA
  (`AS_LIMIT`/`DATA_LIMIT` checked in `Inner::map` and `map_shared`: mmap,
  brk, mremap growth; DATA = private writable VMAs except the stack; a forked
  child applies limits only after its memory is restored), NPROC (fork and
  clone_thread: threads of the caller's euid in proctab >= soft -> EAGAIN
  unless uid 0 or CAP_SYS_ADMIN/CAP_SYS_RESOURCE; F78), CPU (a
  watcher thread per process when finite: SIGXCPU at soft and every second
  after, SIGKILL at hard; ~100 ms accuracy). Fixture `rlimits.rs`, gates
  `s3-rlimits-fixture`, `ef-rlimit-fsize` (`ulimit -f 1; dd` -> 153). Left:
  STACK not enforced (stored, shown in /proc/self/limits); AS/DATA sum the VMA
  map per map call while a limit is finite; MAP_FIXED replace not subtracted;
  a moving mremap briefly counts old+new.
* **D77** (F48 fix) Heap placement: `elf::brk_base_after` starts the break
  above every VMA inside the heap's growth window (`mem::BRK_MAX` = 1 GiB after
  the image end): load-time `[syscall stubs]` placed by `map_near` just above
  the image used to sit right above the break, so `brk(+1 MiB)` failed.
  `map_near` also skips the window for later stubs. Check: `memadv.rs`
  brk_growth (+64 MiB; old build fails).
* **D78** (F50 fix) AF_UNIX datagram/listen setup: `bind` (SOCK_DGRAM) and
  `listen` now create the first named-pipe server instance synchronously
  (`st.reserve.take().or_else(|| instance(&name, false).ok())`) instead of
  leaving it to the Pump thread, so a peer's `send_to`/`connect` right after
  bind no longer sees ERROR_FILE_NOT_FOUND (-> ECONNREFUSED). A datagram send
  that hits ERROR_PIPE_BUSY (all instances in use) waits with
  `WaitNamedPipeW(50 ms)` in a loop (EAGAIN if nonblocking, EINTR on a signal).
  Check: unix fixture 11/15 -> 20/20, and 12/12 under 8 CPU burners.
* **D79** (A13) splice family in `splice.rs`: `splice` (one side must be a
  pipe or a std stream, else EINVAL; offset pointer on a pipe -> ESPIPE;
  SPLICE_F_NONBLOCK on an empty pipe -> EAGAIN), `tee` (PeekNamedPipe via
  `pipe::peek`, does not consume; 1 ms polling wait while empty),
  `copy_file_range` (regular files, flags must be 0, O_APPEND out -> EBADF,
  loops up to 16 MiB per call), `vmsplice` = writev (readv on a read end).
  All copy through a <=1 MiB bounce buffer (no zero-copy). A file input
  advances only by bytes written (like sendfile). shortcut: bytes taken from a
  pipe input are dropped if a later write to the output fails. Fixture
  `splice.rs`, gate `s3-splice-fixture`.
* **D80** (B7/B8, worker branch a3fbe58, merged bbe79fb) pidfd + clone3.
  `FileKind::PidFd{pid,h}` (`pidfd.rs`): h = DuplicateHandle of the child-table
  handle (zombie included) or OpenProcess(SYNCHRONIZE) on proctab's winpid;
  readiness = WaitForSingleObject(h,0) in `events::readiness` (poll/epoll
  POLLIN at exit); survives fork/SCM_RIGHTS via put_h/get_h (snapshot kind 13).
  pidfd_open(434, flags 0|PIDFD_NONBLOCK, cloexec), pidfd_send_signal(424, same
  path as kill), waitid(P_PIDFD) -> wait(Sel::Pid) (nonblocking pidfd without
  WNOHANG -> EAGAIN, as kernel_waitid), CLONE_PIDFD (fd inserted after the
  snapshot, so the child does not inherit it; int written to ptid for legacy
  clone). clone3(435) decodes clone_args (size <64 EINVAL, >4096 E2BIG, nonzero
  tail E2BIG; set_tid/cgroup/CLONE_INTO_CGROUP/CLONE_CLEAR_SIGHAND -> EINVAL;
  stack = stack+stack_size) -> clone_thread or fork. glibc now uses clone3 for
  threads and posix_spawn: python/debian/node gate steps exercise it.
  shortcuts: pidfd_send_signal needs info==NULL; pidfd_getfd -> EPERM; no
  /proc/self/fdinfo. Gates `s3-pidfd-fixture`, `s3-python-pidfd`.
* **D81** (C3, worker branch 34a3976) inotify (`inotify.rs`): container-wide
  ring in named section `Local\winlinux-inotify-<hostname>` (2048 records x
  288 B; slot claimed by fetch_add, seqlock publish). Records keyed by st_ino
  (stable across copy-up, D63): directory watches see child records keyed by
  the parent's ino + name, self events keyed by the object's ino. Header
  `nwatch` makes every emitter a single atomic load when nobody watches. An
  inotify fd keeps wd -> (key,mask) + ring position and drains new records on
  read/poll/FIONREAD; merge of identical consecutive events, 16384 queue cap and
  lapped ring -> IN_Q_OVERFLOW. Emit points are all in engine-syscalls (create,
  open, OpenFile::write incl. sendfile/copy_file_range, truncate, Drop ->
  CLOSE_*, unlink/rmdir (ATTRIB + DELETE_SELF on last link), rename (shared
  cookie, MOVE_SELF), link, chmod/chown/utimes). Fork snapshot kind 14 (renumbered
  from 13 at merge: pidfd took 13) copies watches, not queued events. Name
  padding is to 16 bytes like the kernel (busybox verified). shortcuts: no
  IN_ACCESS; mmap stores / fallocate / host-side (bind mount) changes are
  silent; CLOSE_* per process; readers poll every 2 ms; /proc,/sys watches never
  fire. Gates `s3-inotify-fixture`, `s3-inotifyd`, `s3-python-inotify`.
* **D82** Stale container sweep. Finding: runs that die before their `--rm`
  cleanup (killed, gate timeouts, Ctrl-C of the host process) leaked their
  whole `containers/<id>` dir: 308 dirs / 431 MB on the dev machine. Now
  `Store::claim_container(id, keep)` creates the dir and holds `owner.lock`
  open unshared (share_mode 0) for the life of the top-level `run` process (the
  kill-on-close job ends the container with it), `--keep` writes a `keep`
  marker, and each `run` spawns a thread doing `Store::sweep_containers(60 s)`:
  deletes dirs that are not kept, not `_`-named (`_inspect`), older than 60 s
  and whose lock opens (no live owner). The owner lock is dropped before the
  normal `--rm` delete (an unshared open file blocks it). 308 -> 9 dirs on the
  first run. Note: `--keep` containers made by older binaries have no marker
  and get swept (nothing reopens kept containers yet). This replaces the
  "orphan upper data files" item: container upper layers are never reopened
  (every `run` makes a fresh id), so per-file orphans only matter once a
  restart command exists (S5 docker start) - then sweep upper/<ino> files with
  no Data::Upper inode at mount, before any guest runs.
  Test `overlay_tests::sweep_removes_only_dead_containers`.
* **D83** (C1, part 1) DAC permission checks, `perm.rs`: `Cred::may(inode,
  mask)` = Linux generic_permission (exactly one of owner/group/other classes,
  groups = egid + supplementary) + overrides: CAP_DAC_OVERRIDE (all, but exec of
  a non-directory needs some x bit, even for root), CAP_DAC_READ_SEARCH (read
  files, read+search dirs). Root in the default Docker cap set therefore passes
  everything except exec of non-x files; most hooks short-circuit on the caps
  before walking the overlay (no cost for root). Hooks (sys.rs/lib.rs, overlay
  stays credential-agnostic, put_file exempt): open (R/W from O_ACCMODE, W for
  O_TRUNC, none for O_PATH; virtual /proc,/dev targets unchecked), O_CREAT /
  mkdir / mknod / symlink / link dest = W+X on the parent (after the EEXIST
  check, Linux order), unlink / rmdir / rename source + replaced target =
  `may_delete` (W+X + sticky: file owner, dir owner or CAP_FOWNER, else
  EPERM), truncate (W), chmod (owner/CAP_FOWNER, drops S_ISGID when not in the
  group and no CAP_FSETID), chown (uid change needs CAP_CHOWN; the owner may
  chgrp to its own groups; clears S_ISUID and group-exec S_ISGID on
  non-directories), utimes/utimensat (explicit times: owner/CAP_FOWNER EPERM;
  NULL/UTIME_NOW: owner or write access EACCES), link source
  (protected_hardlinks=1), chdir/fchdir (X), execve (X on the ELF and its
  interpreter), access/faccessat (real ids; root's caps = permitted, others
  none; faccessat2 AT_EACCESS = effective ids; invalid mode/flags EINVAL - the
  old code read a 4th "flags" arg for faccessat(269), which has none).
  Set-uid/set-gid exec: euid/suid (egid/sgid if group-exec) = file owner unless
  no_new_privs; caps then follow Cred::exec (setuid-root gets the bounding set).
  Escape hatch `WINLINUX_NO_DAC=1`. Checks: unit test perm::tests, fixture
  `perm.rs` (as uid 1000: 20 operations + set-uid-root re-exec gives
  (uid,euid)=(1000,0)), gate `s3-perm-fixture`, `s3-dac-nobody` (busybox as
  nobody: /etc/shadow and / denied, /tmp ok).
  Left: (traversal search check: done, D86; S_ISGID dirs: done, D87); getxattr/setxattr checks;
  setfsuid; file capabilities.
* **D84** Crash-consistency bug in unlink (found by the C4 worker from a
  crash-test failure: a dirent whose data file was missing -> NotFound):
  `drop_link` deleted the upper data file INSIDE the redb write transaction, so
  a kill (or a failed commit) before the commit left the committed dirent
  without data. Now `Writer.doomed` collects the inos and `Layer::write`
  deletes their files after `tx.commit()` (`Layer::data_file(ino)` is the one
  place that names them). A kill after the commit leaves an orphan data file
  (space only; inos are never reused). The crash test also had a timing flaw
  (fixed 700 ms sleep from spawn, startup under load ate it): the writer now
  prints "ready" after 25 files and the parent times the kill from there.
  16/16 runs (6 under 12 CPU burners) after both fixes; before: 4/6 + 1/6 fails.
* **D85** (C4/S0-04, worker branch f553d65, merged aee5820) host bind mounts
  `winlinux run -v HOST:GUEST[:ro|:rw]` (repeatable). `engine-vfs/src/hostfs.rs`:
  host objects are overlay `Node`s with `layer == HOST` (usize::MAX) and the
  host path in `inode.data = Inline(path)`, so they stay `Target::Ov` and
  vfs.rs/sys.rs needed no change (`FileKind::Host` reused: fork and SCM_RIGHTS
  work). `Overlay.mounts`/`add_mount`; walk/resolve switch to the host root at
  a mount point (`..` leaves it naturally); lookup/readdir/data_path/size_times
  (fresh host metadata) and create/remove/rename/link/set_meta/copy_up dispatch
  on host nodes; copy_up of a `:ro` mount = EROFS. The CLI creates a missing
  host dir (like docker), canonicalizes to `\\?\`, creates the guest mount
  point (placeholder file for a file mount) and appends the specs to
  `mount_args` so every forked child re-adds them. Parser: trailing `:ro/:rw`
  first, then HOST/GUEST split at the last `:` (drive letters, UNC ok).
  Semantics: POSIX unlink/rename (FILE_SHARE_DELETE), hard links inside one
  mount, EXDEV across the boundary (mv falls back), EBUSY for the mount point.
  Modes: 0777 for everything, 0555 for files with the read-only attribute
  (changed at merge from 0755 so `--user` containers can write their volumes
  under C1; Docker Desktop shows 0777 too). shortcuts (in hostfs.rs): NTFS
  case-insensitive; all root-owned, no per-file exec bit, chown ignored, chmod
  only toggles read-only; host symlinks followed, symlink/FIFO/socket/device
  creation EPERM; st_ino = hash of the lowercased path (changes on rename),
  nlink 1; reserved names (CON, NUL) not special; renaming a dir with open
  handles inside -> EACCES; RENAME_NOREPLACE racy; non-UTF-8 names skipped in
  readdir; no `--mount type=bind` syntax; no inotify events for bind mounts.
  Gates: s3-bind-rw, s3-bind-host-check, s3-bind-ro, s3-bind-fork-mmap,
  s3-bind-host-check2, s3-bind-user.
* **D86** (C1 part 2) Search permission on every directory a path walks:
  `Overlay::resolve_as(.., search)` calls `search(dir_inode)` before each name
  lookup (`resolve` = no-op search, so engine-internal resolution - put_file,
  fork's reopen, the CLI - stays exempt); the cwd prefix of a relative path is
  not re-checked (Linux starts at the cwd). `Vfs::resolve_as` threads it
  through virtual-mount restarts; `Process::lookup` skips it entirely for
  CAP_DAC_OVERRIDE (root) and otherwise checks MAY_EXEC with a cloned Cred.
  `..` is not checked (Linux checks it too; minor). Fixture `perm.rs` +4 checks
  (0644 file inside a 0700 root dir: read and stat EACCES; /dev/null write and
  /proc/self/status read as non-root).
* **D87** (C7) Set-gid directories: `Overlay::create` gives a new entry the
  parent's gid when the parent has S_ISGID, and new directories inherit
  S_ISGID (Debian /usr/local, /var/mail are `drwxrwsr-x root staff`). Fixture
  `perm.rs` checks both. Not done: stripping a requested S_ISGID from a new
  group-exec file when the creator is not in the group.
* **D88** Guest arena 1 TiB -> 16 TiB (`mem::ARENA_SIZE`, reserve only; fork
  cost unchanged, ~75 ms/fork+exec). MariaDB 11.8 reserves
  innodb_buffer_pool_size_max = 8 TiB (PROT_NONE|MAP_NORESERVE) at start.
* **D89** mmap MAP_SHARED_VALIDATE (3) = MAP_SHARED; with MAP_SYNC -> EOPNOTSUPP
  (no DAX). Before, flags 3 fell into the private-copy path: InnoDB's redo log
  (innodb_log_file_mmap=ON) was written to a private copy and ib_logfile0 stayed
  zeros -> "redo log created before 10.2.2". Fixture shm.rs checks both cases.
  Real images now verified: mariadb:11 (gate s3-mariadb: entrypoint init, gosu,
  InnoDB tables, clean shutdown) and eclipse-temurin:21 JRE/JDK (gate s3-java:
  tests/java/H.java - thread pool, GC, implicit null/bounds checks, child).
* **D90** (E1, rest of S3-03) Software ptys, `pty.rs`: /dev/ptmx (also
  /dev/pts/ptmx) opens a new master, /dev/pts/N (N >= 1; 0 stays the host
  console, D27) the slave. One pty = named section `Local\winlinux-pty-<host>-<n>`
  (~45 KiB `Shared`: termios, winsize, locked, fg pgrp, sid, slave_seen, the
  canonical line being edited, `inq` master->slave already cooked, `outq`
  slave->master) + named mutex `-m`. The N_TTY line discipline runs in the
  writer's process: master writes do ISTRIP/IGNCR/ICRNL/INLCR, ISIG (VINTR/VQUIT/
  VSUSP -> signal to the fg group via `sigbox::post`, flush unless NOFLSH),
  ICANON editing (VERASE/VKILL/VWERASE, VEOF, VEOL/VEOL2), ECHO/ECHOE/ECHOK/
  ECHONL/ECHOCTL; slave writes do OPOST/ONLCR/OCRNL. Canonical reads return one
  line (delimiter bit per ring slot; ^D on an empty line = an EOF-marker slot ->
  read 0); raw reads honour VMIN/VTIME. **Liveness without refcounts**: each
  master description holds a handle to named event `-M`, each slave one to `-S`;
  "any slave open" = `OpenEventW(-S)` succeeds. Windows closes those handles
  when a process dies (even TerminateProcess), so the master reads EIO after the
  last slave holder exits (after a slave was ever opened, `slave_seen`), and
  slave reads return 0 / writes EIO once every master is gone. Last master
  close (Drop) = hangup: SIGHUP+SIGCONT to the session leader, SIGHUP to the fg
  group. Numbers: lowest n whose section does not exist (CreateFileMapping
  ERROR_ALREADY_EXISTS -> next), max 255; freed when both ends are closed
  everywhere. New masters start locked (unlockpt). Controlling tty: a session
  leader opening a slave without O_NOCTTY acquires it if the pty has no live
  session (`session_alive` = some proctab row has that sid: a killed leader
  runs no exit code, so the next claimant checks), TIOCSCTTY/TIOCNOTTY, and
  /dev/tty of a session whose ctty is a pty opens that slave (`ctty_of` peeks
  each section's sid; else the console as before). ioctls: TCGETS/TCSETS*/
  TCSETSF flush, canon->raw moves the partial line to inq, TIOC[GS]WINSZ
  (SIGWINCH to fg on change), TIOC[GS]PGRP, TIOCGSID, TCFLSH, FIONREAD,
  TIOCOUTQ, TIOCGPTN, TIOC[GS]PTLCK, TIOCGPTPEER, TCSBRK/TCXONC/TIOC[NE]XCL
  no-ops. fstat/stat agree (virt_stat of /dev/pts/N: S_IFCHR 0620 rdev 136:N,
  ino = path hash; master = /dev/ptmx 5:2) so ttyname works; /dev/pts lists
  live ptys. Fork/SCM_RIGHTS: snapshot kind 15 (n, master) re-attaches by name
  with the child's own token. Readers/writers poll 1->10 ms (like A1).
  shortcuts: no packet mode (TIOCPKT only 0), no IUTF8 multibyte erase, no
  VLNEXT/VREPRINT/VDISCARD, no IXON flow control, no TOSTOP/SIGTTOU/SIGTTIN
  background checks, echo dropped when outq is full, no EIO/SIGHUP for orphaned groups,
  a killed (not closed) last master sends no SIGHUP, /proc/<pid>/stat tty_nr is
  0, slave owner/gid not set (root, 0620), stale `sid` only cleared lazily.
  Checks: unit tests `pty::tests`, fixture `pty.rs` (EIO on a locked slave,
  ttyname/isatty, canonical erase + echo + ONLCR, two lines -> two reads, ^D,
  raw mode, ctty + /dev/tty + tcgetpgrp, ^C -> SIGINT, TIOCSWINSZ -> SIGWINCH,
  master EIO, SIGHUP on master close), gates `s3-pty-fixture`,
  `s3-python-pty` (pty.fork), `s3-tmux` (tmux server, send-keys,
  capture-pane). Also verified by hand: util-linux `script -qc`, coreutils
  `stty -a` on the pty.
* **D91** (B1, part) Warm fork spare (`fork.rs` `SPARE`, `start_child`,
  `take_spare`). Measured with `WINLINUX_TIMING=1` (new debug aid
  `engine_syscalls::timing`: prints ms since the host process was created at
  fork/exec phases): a forked child reached `main` ~106 ms after CreateProcess
  (Windows process startup of the 9 MB winlinux.exe), mount 17 ms, restore 4 ms,
  exec of busybox 5 ms read + 25 ms ELF/rewrite + 10 ms ld-musl. The snapshot
  is now split: `start_child` spawns `__fork <h>` and immediately sends the
  header (magic, entry stub, mount args), so the child mounts the container and
  blocks on the body; fork() takes the process's spare if it is still alive
  (else starts one synchronously), writes the body, and a background thread
  starts the next spare. A spare whose parent ends unused reads EOF before the
  body and exits 0 silently. Only processes that have forked keep one (one each).
  `WINLINUX_NO_SPARE=1` disables. Result (noisy machine, interleaved A/B): 30 x
  `/bin/true` in sh 2.5-7.1 s with spares vs 4.8-9.0 s without (best case
  84 vs 160 ms per fork+exec). shortcuts: one spare per process (Go's ~13
  concurrent forks still start most children cold); an idle spare counts as a
  process for a job ActiveProcessLimit (`--pids-limit`, S4-01): another process
  can get EAGAIN one fork early; the spare inherits the std handles at its start.
  Next for exec speed: cache the rewriter's output per (file, load address).
* **D92** Fork snapshot writes are uninterruptible (`pipe::write_uninterruptible`
  used by `PipeW`): they went through the guest's interruptible `pipe::write`
  (D46), so a signal pending in the forking thread while the child was slow to
  drain the pipe cancelled the write -> "fork: snapshot failed: errno 4" ->
  fork EAGAIN. Seen once in s3-mariadb under heavy machine load.
* **D93** S4-01 merged (job-object limits `--memory/--cpus/--pids-limit`,
  real cgroup v2 files from the job; see `.harness/notes/S4-01.md`). Note: the
  warm fork spare (D91) is a live process, so it counts against `--pids-limit`.
* **D94** `/proc/self/maps` shows exactly one `[stack]` line: the main-stack
  guard page (PROT_NONE) prints unnamed, and MAP_STACK maps are unnamed (as on
  Linux; only the main stack is `[stack]`). musl Ruby's `get_main_stack` scans
  maps for the FIRST `[stack]` line and sizes the stack as `to - rlimit` from it;
  with a thread stack (MAP_STACK, lower address) or the guard line first,
  `reserve_stack` alloca'd RSP into unmapped memory -> Windows cannot dispatch
  the fault (no room for the exception record, B4) -> host process dies with
  c0000005, no VEH, no message (sweep F2). Also `STACK_SLACK` (1 MiB mapped
  below the 8 MiB rlimit part) so code that touches down to `top - RLIMIT_STACK`
  (glibc `pthread_getattr_np` reports exactly that) never lands on the guard.
  Gate: `s3-maps-stack`. Debug tools added while hunting this:
  `WINLINUX_VEH_TRACE=1` (VEH prints every exception: code/rip/rsp) and
  `cargo build --release -p cli-runner --example faultcatch` -> a Win32-debug-API
  runner that prints first-chance AVs and the second-chance crash with rip/rsp
  (`faultcatch.exe <ABSOLUTE path to winlinux.exe> run ...`). Use it whenever the
  host dies silently.
* **D95** `GuestMemory::map_shared` protects the view before recording it: a
  refused prot (BEAM's JIT probe maps a memfd PROT_READ|PROT_EXEC, our file
  sections are not executable -> EACCES) used to leave the VMA and view
  recorded, and every later fork failed rebuilding it ("fork: shared vma
  0x300000000000: errno 13", sweep F3: elixir, rabbitmq). BEAM falls back to a
  single RWX map, which works. Test: `mem_tests::refused_shared_prot_leaves_no_vma`.
* **D96** S5-01 merged: `winlinux-dockerd.exe` (crate `docker-api`), Docker
  Engine API v1.45 over TCP (`--host tcp://127.0.0.1:2375`) and a named pipe
  (`--pipe NAME` -> `\\.\pipe\NAME`; docker CLI: `-H npipe:////./pipe/NAME`).
  Each container = one `winlinux run --cid <id>` child (hidden flag: forces the
  container id/hostname, so named objects and `sigbox::post(cid, 0, 1, sig, 0)`
  reach its init). Done: ping/version/info/events, images list/inspect/pull,
  containers create/start/wait/list/inspect/logs/attach/kill/stop/restart/
  delete/prune/resize. 501: image delete, exec (the running container's
  `upper.redb` is locked by its own process). Shortcuts (see
  `.harness/notes/S5-docker-api.md`): `-t` streams raw bytes (no pty yet; D90
  ptys could back it), image Size 0, no `filters=`, logs replay whole file,
  pipe has the default ACL. Tests: `cargo test -p docker-api -- --ignored`
  (gate stage 5). NOT verified against a real `docker.exe` (none installed).
* **D97** SCM_RIGHTS-received handles are duplicated NON-inheritable
  (`unix.rs take_fds`). They were inheritable, so any CreateProcess while the
  fd was open (the D91 warm spare, spawned right after every fork) inherited
  it and held it for the spare's whole life: Erlang ports (`System.cmd`,
  `open_port(..., [exit_status])`) never saw EOF on the child's stdout pipe,
  which erl_child_setup received by SCM_RIGHTS, and hung. Rule (F30): no guest
  handle may ever be inheritable; only the fork pipe's read end is, briefly.
  Fixture: unix (closes a received pipe write end after a fork; expects EOF).
* **D98** The syscall/fs: rewriter sweeps only SHF_EXECINSTR sections of an
  executable segment (main exe + interpreter: goblin section headers in
  `load_elf`; ld.so-mapped libs: `elf::code_ranges` reads the file's section
  headers in `Process::rewrite_exec`, for mmap PROT_EXEC and mprotect +X).
  Binaries linked with one R+X LOAD from offset 0 (lld `--no-rosegment`:
  rustup's musl `cargo`, `rustc`, `librustc_driver.so`) carry .dynsym/
  .dynstr/.rela/.rodata in the executable segment; the linear sweep decoded
  their bytes as `fs:`/`syscall` sites and patched them, so ld-musl printed
  "Error relocating ...: <garbage>: symbol not found" (sweep F1). Files without
  section headers still get the whole-segment sweep (shortcut in rewrite.rs).
  Verified: `cargo new && cargo build && ./target/debug/hello` in
  rust:1-alpine. Test: `elf::code_ranges_tests`.
* **D99** seccomp is real (`seccomp.rs`): seccomp(2) STRICT / SET_MODE_FILTER /
  GET_ACTION_AVAIL / GET_NOTIF_SIZES and prctl PR_SET/GET_SECCOMP. Classic-BPF
  programs are validated like Linux (seccomp opcode subset, aligned loads < 64,
  forward in-range jumps, ends in RET, <= 4096 insns, 32768 total) and run in
  `run_thread` before every syscall dispatch: ALLOW/LOG run it, ERRNO(n)
  returns -n without running it, TRAP forces SIGSYS (si_code SYS_SECCOMP,
  si_call_addr/si_syscall/si_arch/si_errno), KILL_* end the process with
  SIGSYS, strict mode allows read/write/exit/rt_sigreturn and SIGKILLs the
  rest. Installing needs no_new_privs or CAP_SYS_ADMIN (EACCES). State is a
  per-host-process static (one guest process per host process): kept over
  exec, copied in the fork snapshot after rlimits. Shortcuts: filters apply to
  all threads (as TSYNC), KILL_THREAD kills the process, no TRACE/USER_NOTIF
  (TRACE = ENOSYS, NEW_LISTENER = EINVAL), /proc/<pid>/status still shows
  `Seccomp: 0`. Fixes archlinux pacman (download sandbox: `pacman -Sy` and
  `-S which` work; sweep F5). Gate: `s3-seccomp-fixture`; unit tests in
  `seccomp::tests`.
* **D100** `winlinux exec [-t] [-e] [-w] [-u] CID CMD` (session 9). A new host
  process mounts the same overlay (the upper layer already takes several
  processes, so the S5 note "exec needs a request channel" was wrong), joins
  the container's job, and registers itself as pid = Windows pid, ppid 0, its
  own session. Everything else is shared by name (proctab, sigbox, ptys, all
  keyed by the container id). `run` writes `containers/<cid>/run.json`
  (mount_args, net, hostname, configured env, workdir, user) for it. The job is
  now named `Local\winlinux-job-<cid>`: opening it is also the "is it running"
  test; exec closes its handle at once so kill-on-close still follows init.
  `launch()` in cli-runner/main.rs is the shared tail of run and exec.
* **D101** `-t` without a console (`relay.rs`): fds 0-2 are a D90 pty that the
  process leads, and the host process relays between the pty master and its own
  stdin/stdout. Used by `run -t` with piped stdio (dockerd) and always by
  `exec -t` (also on a console: raw VT mode, so it never touches the console
  state init may own; `WINLINUX_RELAY` tells forked children to leave the
  console alone). `relay::drain` runs before every exit, so no output is lost.
  `pty::resize(cid, relay winpid, rows, cols)` and `proctab::peek(cid)` work
  from outside the container (docker resize / top). stdin EOF does not close
  the terminal (as docker). NOT verified by hand: `exec -t` on a real console.
* **D102** Bridge networking (`bridge.rs`): a container address 172.B.C.D
  (B = 17..=31) IS the Windows loopback address 127.B.C.D; net.rs translates
  every sockaddr at the guest boundary (table in the module header). Containers
  can listen on the same port, reach each other by address, see each other's
  (and their own) addresses in accept/getpeername//proc/net/tcp/netlink, and
  nothing is exposed on the LAN. The gateway 172.B.0.1 is the Windows host.
  `127.0.0.11:53` maps to 127.(B+128).C.D:53: a DNS server for the container
  can be served there per container (dockerd). `-p` is a proxy in the run
  process (`cli-runner/publish.rs`, TCP on v4+v6, UDP with per-client sockets).
  CLI: `--network host|bridge|none --ip -p --add-host --dns --hostname`;
  `winlinux run` defaults to host networking, `-p`/`--ip` imply bridge. The
  address is claimed by a named mutex `Local\winlinux-ip-<ip>`; automatic ones
  come from 172.30.0.0/24. nginx's `listen [::]:80 ipv6only=on` is parked on a
  free ::1 port. Shortcuts: no isolation between networks; a server on the
  container's 127.0.0.1 is reachable from other containers; UDP servers on a
  fixed port cannot send outside; a self-connection always looks like 127.0.0.1.
* **D103** chroot(2): `Process::root`, passed to `Overlay::resolve_as`: absolute
  paths and symlinks start there, `..` stops there; getcwd strips it
  ("(unreachable)/..." outside). Inherited by fork. /proc, /dev, /sys are not
  visible inside (they are mounts of the real root), as on Linux. Fixture
  `chroot`. Remembered by path (shortcut: a renamed root detaches).
* **D104** The gate runs its container steps in 3 parallel shards after one
  prep phase (`init.ps1`; `-Serial` for the old behaviour, `-Shard prep|1|2|3`
  for one part). Bind-mount, limit and dockerd steps stay in order in shard 1.
  `scripts/sweep.sh [-j N] [NAME...]` is the tracked image sweep (40 images).
* **D105** Port registry (`ports.rs`): a listening/bound container socket registers
  its guest port in a named section `Local\winlinux-port-{tcp|udp}-{ip}-{port}`
  whose value is the real Windows port. When a host service already holds the
  port on 0.0.0.0 (Postgres on 5432, 445, 135...), the socket gets a free port
  and the guest never notices (getsockname, /proc/net, accept, connect, `-p`
  translate). A TCP connect to an unregistered container port is ECONNREFUSED:
  before, a container's 127.0.0.1:5432 reached the *host's* Postgres.
* **D106** MAP_SHARED beyond EOF (bolt/etcd/influxdb, LMDB): `map_view` reserves
  the whole length (`NtMapViewOfSection` + MEM_RESERVE, writable files only);
  a fault past the end calls `NtExtendSection` when the file has grown, else
  SIGBUS. Fixture `shm`. This was sweep item F7.
* **D107** dockerd networking: `Daemon::join_networks`, `dns.rs`; see
  `docs/S5-docker-api.md`. `--network container:ID` in the CLI reads that
  container's run.json and joins its address without claiming it.
* **D108** setuid/setgid/setgroups need CAP_SETUID/CAP_SETGID in the effective
  set, not euid 0 (setpriv in the redis and couchdb entrypoints sets the uid
  first and keeps capabilities), prctl GET/SET_SECUREBITS (only KEEP_CAPS).
  Also new: fchmodat2, symlinks in the middle of /proc and /dev paths
  (`/dev/fd/63`: bash `<(...)`), chmod through `/proc/self/fd/N`.
* **D109** Syscall patch plans are cached (`engine-cpu/src/plan.rs`): finding the
  patch sites decodes all code (0.8 s for node), applying a plan touches only the
  sites. `<store>/plans/<sha256>`; the key covers the code bytes, the symbols and
  the source of plan.rs/rewrite.rs, so entries never go stale; checksummed; only
  for code >= 64 KB. Cached and fresh plans go through the same apply code.
  `WINLINUX_NO_PLAN_CACHE=1` disables. Medians off/on: node 1.16/0.46 s, python
  ssl 0.63/0.50, perl 0.15/0.11, 15 commands in sh 0.78/0.58, 10 dpkg in bash
  1.02/0.67. Left for node: about 220 ms (hash, symbols, copying the ELF).
* **D110** Volumes, anonymous volumes and tmpfs are small Linux filesystems (a `Vol`
  in `overlay.rs`: the same redb + files as a container's upper layer, mounted at a
  path), because databases chown, chmod and symlink their data directory, which a
  Windows folder cannot do. New volumes are seeded from the image. Host folders
  (`-v C:\x:/y`) keep the old limits: postgres on one fails in `initdb`.
* **D111** `docker build` = the classic builder API inside the daemon, not BuildKit
  (that needs gRPC over h2c plus the session protocol). load/save/commit too. How:
  `docs/S5-docker-api.md`. Containers pin their image by id.
* **D112** Restart policies are applied when the daemon starts.
* **D113** Sandbox (S4-02). `winlinux run`/`exec` starts itself again (same command line)
  under a restricted token and stays outside as the *supervisor*: it holds the job (the
  only handle, so killing it kills the container: 5 processes gone in 41 ms), the
  container lock and the broker, cleans up, and passes on the exit code. The inner
  process knows it is inside by `WINLINUX_SANDBOX=<cid>` (`sandbox::active()`); this
  selects code paths only, the token is what confines. `WINLINUX_NO_SANDBOX=1` runs
  everything in one process as before (debugging; use it for `run` AND `exec`).
  Token = `CreateRestrictedToken`: no privileges, Administrators deny-only, low integrity,
  restricting SIDs = TrustedInstaller (System32 files), Everyone, logon session, "all
  containers" `S-1-9-2003791467-1`, "this container" `S-1-9-2003791467-2-<hash of cid>`.
  An access needs a grant to the user AND to one of these. `BUILTIN\Users` is left out on
  purpose (it can read most of C: and D:), so is `RESTRICTED` (it can read HKCU).
  Mitigations: no win32k calls, no extension DLLs, no remote or low-label images, no
  child processes. No Arbitrary Code Guard: the rewriter and JITs make code.
  Cost: +24 ms per `run` (156 -> 180 ms); forks are not slower.
* **D114** What a container may open: its own directory (write), the image store (read),
  `plans/` and volumes (write, all containers). `prepare_store` adds these grants once per
  store (26 s for 125k blobs; marker `sandbox-acl-1`), new files inherit them. The user's
  own folders are never changed. Named objects shared between containers or with dockerd
  are made with `sandbox::shared()`, named pipes with `sandbox::private()`.
* **D115** Broker (S4-03): pipe `\\.\pipe\winlinux-broker-<cid>`, a message = list of byte
  strings, requests `open stat readdir create remove rename link set_meta` (checked
  against the `-v` mounts in `hostfs::serve`), `fork` (starts the `__fork` child with the
  same token and job), `net` (adapters: `GetAdaptersAddresses` is an RPC the token cannot
  make), `settings`. It serves only processes of the container's job: a pid alone could
  be reused by a program of the user (tested).
* **D116** dockerd listens on its named pipe only; TCP needs `--host`. The API has no
  login, containers reach the host's loopback, and the API can mount any folder: with the
  old default (127.0.0.1:2375) any container could leave the sandbox. Containers cannot
  open the pipe (tested).
* **D117** Blob collection (`gc.rs`): `winlinux prune`, `docker image prune`, `docker builder
  prune`. Everybody who adds blobs or runs a container holds `blobs.lock` shared; the
  collector needs it alone, else it does nothing. It reads every `layers/*.redb` and every
  `upper.redb` (containers, tmpfs, volumes) first; one unreadable file ends it before the
  first deletion. `rmi` alone only drops the layer databases.
* **D118** An address in 172.17-31 is a container only if it is in the container's own /16
  or claimed by a live one; others go to the real network. New networks skip ranges the
  host is in (F75).
* **D119** The syscall entry page is at 0x0FFF_0000_0000 in every process (F76).
* **Upper-layer crash recovery** (session 7, previously untested):
  `overlay_tests::upper_layer_survives_killed_writer` kills a writer process
  (create dir/file + write data + some unlinks in a loop, like `tar x`) with
  TerminateProcess 4 times mid-run; the layer reopens, every dirent resolves,
  every file is whole or empty (the one being written), creates continue.
  Data files are created before the inode commit, so a kill can leave orphan
  data files (space only) but never a dirent without data. Power loss / disk
  cache durability is still unverified (needs real hardware: D64).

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
crates/engine-cpu      mem.rs      GuestMemory: 1 TiB arena reserved at 0x1000_0000_0000 (OS-chosen
                                   fallback) + per-64K reservations for fixed addresses outside it;
                                   VMA BTreeMap at 4K granularity; map/unmap/protect/remap/brk;
                                   PROT_NONE = reserved-but-uncommitted; map_near (±1 GiB, for stubs);
                                   Drop releases every reservation. Guest addr == host addr.
                       elf.rs      load_elf (goblin): ET_EXEC fixed, main PIE bottom-up, interpreter
                                   top-down; collects STT_FUNC as branch targets, rewrites PF_X
                                   segments while still RW; build_stack (argv/envp/auxv, AT_RANDOM,
                                   AT_HWCAP, AT_BASE, 8 MiB stack + guard); brk_base_after
                       cpu.rs      ThreadCtx (regs + 12 KiB XSAVE area). winlinux_enter_guest saves host
                                   callee-saved GPRs/xmm6-15/MXCSR/FCW, xrstor guest state, wrfsbase,
                                   popfq, jmp. Syscall stub -> `mov r11, gs:[0x1480+tls*8]` (ctx via
                                   TlsSlots) -> winlinux_syscall_entry (save GPRs, rflags, xsave64,
                                   stop=1, exit_to_host). VEH: (1) AV + guest instr uses FS + FS base
                                   lost -> wrfsbase & retry (FS_REPAIRS counter); (2) ud2 at a
                                   registered site -> emulate syscall entry; (3) else fault -> exit
                                   with STOP_FAULT (code/addr/access/rip).
                       rewrite.rs  linear-sweep iced decode of each exec region; per `syscall` site
                                   plan a >=5-byte window of whole Next-flow instructions that are not
                                   branch targets, relocate them into a stub (BlockEncoder),
                                   `mov rcx, ret; jmp [entry]`; patch E9 + CC fill; else ud2 fallback.
                                   Regions with 0F05 bytes but no syscall instr are skipped.
                       backend.rs  CpuBackend trait (on_exec_mapping / on_code_invalidate /
                                   run_thread -> Syscall{nr,args} | Fault{..}); NativeRewriterBackend
crates/engine-syscalls lib.rs      Process {mem, cpu, vfs, fds, cwd, exe, cmdline, comm, umask, sig,
                                   hostname, strace}; exec() (shebang up to 4 levels, PT_INTERP,
                                   point-of-no-return teardown, CLOEXEC, handler reset); run() loop
                                   (Flow::Ret/Exit/Exec; faults print VMA names, exit 139)
                       shm.rs      section objects for MAP_SHARED: anon_section / file_section (D24)
                       pipe.rs     overlapped named-pipe pairs, pipe::io / read / write (+ _std) (D25)
                       futex.rs    in-process futex queues; cross-process waits poll the word
                       guest.rs    the only unsafe guest-memory accessors: slice/slice_mut/read_val/
                                   write_val/cstr/path/str_array, all VMA-checked (EFAULT)
                       vfs.rs      Vfs = Overlay + virtual mounts /dev /proc /sys (mount hook of
                                   Overlay::resolve); VNode {Dir, File, Symlink, Dev, FdLink};
                                   OpenFile {kind: Host(file)|Empty|Dir(snapshot)|Mem|Dev|Stdio,
                                   flags, pos}; FdTable; stat synthesis; statx
                       sys.rs      dispatch(): ~150 syscalls (file I/O, *at family, stat/statx,
                                   getdents64, mmap file-backed + rewrite, mprotect(+EXEC => rewrite),
                                   brk, mremap, ioctl tty subset, fcntl, xattr from layer PAX
                                   xattrs, rlimits, uname 6.6.0-winlinux, clocks, getrandom,
                                   execve, exit_group...). Unknown => ENOSYS (logged with --strace or
                                   env WINLINUX_WARN=1)
crates/cli-runner      winlinux.exe (clap): pull, images, inspect-fs,
                       run [--strace] [--host-elf F] [-e K=V] [-w DIR] [--keep] IMAGE [CMD..]
                       (image Env/WorkingDir/Entrypoint/Cmd, PATH lookup like runc, HOSTNAME =
                       container id, upper layer deleted after exit unless --keep);
                       crash.rs prints fault rip as exe+offset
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

* **F6** FS-repair path verified: in a 3e9-iteration fs:-relative loop the VEH
  repaired FS 7 times (`FS_REPAIRS`); guest kept running correctly.
* **F7** Alpine busybox's main text segment contains `0F 05` byte pairs but no
  `syscall` instructions (all syscalls are in ld-musl). The rewriter used to
  request a 0-byte stub area => EINVAL => exec failed with ENOEXEC. Fixed.
* **F8** Alpine's busybox `sh` forks even for applets like `cat`/`rm` (no NOFORK
  for them) — fork (S3-04) is needed for most shell scripts.
* **F9** Debian glibc 2.36 runs without vDSO, with rseq/clone3 returning ENOSYS,
  and with `set_robust_list` as a no-op.
* **F10** PowerShell 5.1 + `$ErrorActionPreference='Stop'` turns any stderr line
  of a native command (cargo's "Finished ...") into a terminating error;
  `Invoke-Step` sets 'Continue' locally and judges by exit code.
* **F12** Rust's buffered `std::io::stdin()` would over-read input that a
  forked child is meant to see (shell `read` loops). Guest stdio now uses raw
  ReadFile/WriteFile on the std handles (also avoids Rust's UTF-8 check on
  console writes).
* **F13** PowerShell 5.1 strips/mangles embedded `"` in arguments to native
  exes (`awk "{print \$2}"` arrives broken). Keep gate commands quote-free.
* **F14** Windows `std::process::Command` spawns with bInheritHandles=TRUE, so
  every inheritable handle (our pipe ends) reaches the child at the same value —
  the basis of pipe inheritance across fork.
* **F15** musl's `pthread_exit` unmaps the thread's own stack and then calls
  SYS_exit from asm (`__unmapself`). Any host code that touches the guest stack
  between those syscalls crashes the host. The syscall entry now captures
  RFLAGS on the host stack and resumes after syscalls without a stack frame
  (rcx == rip && r11 == rflags fast path in `winlinux_enter_guest`).
* **F16** libuv (node) needs: epoll, eventfd, socketpair(AF_UNIX) for child
  stdio, SIGCHLD delivery for child exit, capget, /proc/stat per-CPU lines (for
  `os.cpus()`); io_uring_setup returning ENOSYS is fine.
* **F17** WSAPoll is the only cheap way to wait on many Winsock sockets
  without IOCP; poll/select/epoll checks record not-ready sockets in a
  thread-local wait set and `wait_set_poll` WSAPolls them instead of sleeping,
  so socket readiness wakes a waiter at once (pipes still use 1→10 ms backoff).
  Before this, apt downloads ran at ~480 kB/s; after, ~1 MB/s+ (network-bound).
* **F18** Windows fails `connect()` to a closed loopback port only after ~2 s
  (SYN retries after RST); Linux fails at once. Fixed for loopback (D21).
* **F19** `timeout N winlinux.exe ...` from Git Bash does not always kill the
  native process tree (a node server stayed alive and locked winlinux.exe for
  the next `cargo build`). Kill leftovers with `taskkill //PID <pid> //F`.
* **F20** `PeekNamedPipe` on a *synchronous* pipe handle blocks while another
  thread (or another process sharing the inherited handle) is inside a blocking
  `ReadFile` on the same handle: synchronous I/O is serialized per file object.
  Symptom: python `multiprocessing.Pool` hung at exit. Its worker-handler
  thread polled the outqueue pipe while the result-handler thread was blocked
  reading it. Fixed by D25 (overlapped pipes); covered by `shm.rs` step 5.
* **F21** Debugging hangs: `--strace` now also prints an entry line
  `name(args) ...` for syscalls that can block (read, poll, select, futex,
  wait4, nanosleep, epoll_wait, accept, recvfrom, ...). A thread whose last line
  ends in `...` is blocked there. Each strace line is one write, so the output
  of several processes no longer interleaves mid-line.
* **F22** Python `multiprocessing` sem_open path: glibc creates
  `/dev/shm/sem.XXXXXX` temp file, ftruncate, MAP_SHARED, `link()` to
  `sem.<name>`, unlink temp; sem_wait is a shared FUTEX_WAIT_BITSET (op 0x109).
* **F23** Message-mode named pipes: when ReadFile returns ERROR_MORE_DATA the
  buffer was filled completely. PeekNamedPipe's lpBytesLeftThisMessage gives
  the rest. A pipe instance accepts a client (CreateFile succeeds) as soon as
  it is created, even before ConnectNamedPipe. ConnectNamedPipe then reports
  ERROR_PIPE_CONNECTED. A write larger than the server's buffer size stays
  pending until the reader drains it.
* **F24** A helper host thread (signal listener, timer thread) must not hold an
  `Arc<Process>`: the fork child's main returns and drops its Arc expecting the
  Process (and its FdTable) to drop, which closes sockets gracefully. With an
  extra Arc alive, ExitProcess tears Winsock down with the sockets still open
  and the peer gets ECONNRESET instead of the data + FIN (net fixture failed
  3/3). Hold a Weak and upgrade only while raising.
* **F25** busybox `timeout` forks a watcher grandchild that signals its
  *grandparent* (the process that execs the command), so kill() must reach
  non-children. ash gives a background job stdin = /dev/null in non-interactive
  shells, even with `<&0` (dup it to another fd first to test a blocked read).
* **F26** CPython only runs Python-level signal handlers from its eval loop
  after the C-level handler set a flag, so a signal to a thread busy in
  bytecode without syscalls is never seen until async injection exists.
* **F27** Windows dispatches *every* user-mode exception (AV, ud2, single-step)
  on the thread's current stack, i.e. the guest stack, writing ~2–5 KiB below
  RSP (F3 measured only that the red zone survives). Go goroutine stacks are
  small and adjacent, so a VEH FS repair inside a goroutine overwrote the
  neighbouring goroutine's frames: the Go toolchain failed with
  `unexpected return pc ... called from 0x7ff6...` (a host return address on a
  goroutine stack) and random sha256 slice panics, even with
  GODEBUG=asyncpreemptoff=1. Fix: D31 removes FS repairs from hot paths, D30
  injects signals without an exception. Still on the guest stack: ud2 syscall
  fallback sites, unpatchable fs: sites, genuine guest faults (SIGSEGV
  handlers, Go nil-pointer panics) — see §7.
* **F28** Go 1.23 `os/exec` calls `pidfd_open` (ENOSYS => falls back), then
  `waitid(P_PID, pid, WEXITED|WNOWAIT)` and then `wait4`. A waitid that reaps
  makes the wait4 fail with ECHILD ("wait: no child processes").
* **F29** CPython 3.12: `signal.alarm(1); while True: x += 1` gets the handler's
  exception at once, but `while True: pass` still printed an uncaught
  TimeoutError traceback here. Believed to be CPython (the bare JUMP_BACKWARD
  loop is not covered by the try's exception table), not a winlinux bug;
  **not verified against real Linux**.
* **F30** Fork used to pass guest fds by *handle inheritance*
  (`CreateProcess(bInheritHandles=TRUE)` + handle values in the snapshot). With
  many concurrent forks (Go runs ~13 at once) that is racy twice over: (1) a
  handle value closed and reused between the spawn and the snapshot maps the
  child's fd to the wrong pipe (Go saw empty `compile -V=full` output); (2) every
  inheritable pipe end of the parent leaks into every child, so EOF never
  arrives while any child lives. Now guest handles (pipes, AF_UNIX) are created
  non-inheritable and `write_snapshot` DuplicateHandle's each fd's handle into
  the child (`dup_into`); only the snapshot pipe's read end is inherited.
* **F31** redb 5 `MultiWriter` across processes: during the Go build hangs a
  process sat in `commit()` holding the writer lock forever (instrumented:
  "body done", never released) while all others waited in `begin_write`/open.
  Root cause not isolated (an in-process two-handle stress test does not
  reproduce it, and F32 was found later in the same hunt). Defence: every
  transaction on a writable layer runs under a named mutex per database file
  (`engine-vfs/src/gate.rs`, D33). A *file-lock* gate (std `File::lock`)
  deadlocked by itself: a blocking LockFileEx on a synchronous handle shared by
  threads holds the file object, so the holder's UnlockFileEx waits behind it
  (same mechanism as F20); with FILE_FLAG_OVERLAPPED std's wait completed early.
* **F32** `OpenFile::read/write` held the file's `pos` mutex across *blocking*
  stream reads (pipe, console, AF_UNIX, eventfd, timerfd, signalfd). Fork's
  `encode_file` locks `pos` of every fd, so a fork while another thread blocks in
  a pipe read waited for that read; with two concurrent forks whose children
  feed each other's pipes this deadlocked (the Go build hang). Only seekable
  files take `pos` now (`OpenFile::seekable`); fixture `fork_pipe.rs` covers it.
* **F33** Go's netpoller registers every fd EPOLLET. Level-triggered reporting
  (old shortcut) made `epoll_pwait(-1)` return the always-writable pipe end
  forever: one thread spinning at 100% CPU (530 MB of strace in 2 min). EPOLLET
  is now emulated (D34).
* **F34** Debugging hangs without a debugger: `scripts/stackscan.ps1 -ProcessId N`
  suspends each thread, scans its stack for return addresses into winlinux.exe
  and symbolizes them with llvm-nm (the gnu release exe keeps ~23k symbols).
  Stale values appear too; read the first frames per thread. This found F32.
* **F11** Startup cost: busybox `ls` ≈ 0.1 s end to end, debian `ls` ≈ 0.2 s
  (release build), dominated by redb layer opening + rewrite of libc.

* **F35** Named-pipe quota (measured, session 5): from the write end,
  `WriteQuotaAvailable` = 65536 for an empty 64 KiB pipe, **0 while a reader
  has a 64 KiB ReadFile pending** (32768 with a 32 KiB read pending), 536 with
  65000 bytes buffered. A WriteFile larger than the free space pends WHOLE
  (nothing copied); CancelIoEx then completes it with 0 bytes and the buffer
  is unchanged. After the reader closes, the quota still reads 65536 but
  NamedPipeState = 4 (closing). Unit test `pipe::tests`.
* **F36** Rust `FileExt::seek_write(buf, u64::MAX)` reaches NtWriteFile with
  ByteOffset = -1 (FILE_WRITE_TO_END_OF_FILE): atomic append on a normal
  synchronous handle; 2 processes x 200 lines -> 400 intact lines.

* **F37** ExitProcess with open Winsock sockets resets them: a peer of a
  process that wrote 100000 bytes and called `_exit` read 0 bytes +
  ConnectionResetError; closing the sockets first delivers all bytes + EOF.
* **F38** `kill -9 1` never killed the container: OpenProcess(1) fails on
  Windows, so it returned ESRCH. Now it is ignored like Linux init.
* **F39** musl's PI mutex uses FUTEX_LOCK_PI/UNLOCK_PI | PRIVATE (0x86/0x87);
  glibc 2.36 PTHREAD_PRIO_INHERIT mutexes use the same ops.

* **F40** Readers racing a rename-over saw EIO when the dirent and the inode
  were read in two read transactions (the inode was freed in between).
* **F41** With atomic create, a racing plain O_CREAT gets EEXIST from the
  overlay and must reopen; Linux never returns EEXIST without O_EXCL.
* **F42** redb 5.0.1: `set_durability(Durability::None)` on a multi-process
  database returns NonDurableCommitUnsupported. FlushFileBuffers per commit
  costs ~5 ms under disk load; FILE_FLAG_WRITE_THROUGH costs 0.8-2 ms.
* **F43** `:` is a POSIX special builtin: a redirection error on it
  (`: >/dev/tty`) exits a non-interactive sh; use `true` in gate commands.
* **F44** Open bug: `s3-fifo` hung once under load: the writer's FIFO open got
  EINTR ("Interrupted system call"), and the reader then blocked forever in
  `pipe::open_fifo` waiting for a writer that had exited. Not reproduced alone
  (10/10). Suspect a spurious EINTR in the FIFO open path.
* **F45** Windows' TCP table lists a dual-stack listener in both tcp and tcp6
  (Linux: tcp6 only).

* **F44 resolved** (D70): root cause was SIGCHLD raised *after* wait4 was
  woken; a late SIGCHLD with ash's handler interrupted the next FIFO open.
* **F46** PowerShell 5.1 strips/mangles `"` inside a single-quoted script block
  argument passed to a native exe: gate commands must avoid double quotes (use
  `''x''` for a quoted string, `chr()` in python one-liners, `read a b c < f`
  instead of `cut -d" "`).
* **F47** `cpu_tests::interrupt_never_stops_inside_fs_stub` flaked under load
  (guest loop finished after 21 kicks); now time-bounded (rcx = MAX, host sets
  rcx = 1 after 3000 stops or 60 s).
* **F48** Open bug (worker report, not investigated): `brk(cur + 1 MiB)` fails
  in a plain static fixture with no limit set while +4/+16 KiB work; some
  mapping sits within 1 MiB above the heap start (heap base 0x1000_0007_6000:
  `brk_base_after` puts the heap right after the image *inside the arena*,
  where the next mmap can land). glibc/musl fall back to mmap, so it is mostly
  invisible; fix by reserving a heap gap (Linux leaves a random gap and mmaps
  top-down far away).
* **F49** `--user` resolution checked against the moby source
  (daemon/oci_linux.go getUser, moby/sys/user GetExecUser): uid/gid/home from
  passwd; explicit group => no /etc/group memberships; numeric uid not in
  passwd => gid 0, groups [0]; empty spec => first uid-0 entry and its
  memberships; AdditionalGids = [primary gid] + memberships + --group-add.
  Moby does NOT de-duplicate the primary gid; runcfg.rs does (setgroups output
  identical for `id`). Not runtime-verified (no Docker here).
* **F50** `s3-unix-fixture` failed once (worker run) at unix.rs:141 with
  ECONNREFUSED on a path-bound AF_UNIX datagram `send_to`; passed on reruns.
  Suspect a bind/send race in unix.rs datagram setup. **RESOLVED (D78)**: debug
  showed ERROR_FILE_NOT_FOUND - the first pipe instance was created later by
  the Pump thread; PIPE_BUSY retry alone was not enough (11/15).
* **F51** Subagents started with `isolation: worktree` may branch from an OLD
  commit (session 7: two of three started at 76af4d3, before sessions 5-6),
  so their gates do not test current main. Tell workers to run
  `git merge --ff-only main` (or check `git log -1`) first, and always gate
  the merged tree.
* **F52** The Bash tool's safety check blocks commands containing `rm` inside
  `sh -c` strings; use `unlink` in manual Bash-tool runs (PowerShell gate
  steps are unaffected).
* **F53** `Invoke-Step` logs (`.harness/logs/<step>.log`) are UTF-16 with BOM:
  `tr -d '\000'` before grep. They hold stdout only - a failing Rust test's
  panic message is on stderr: rerun the test alone to see it.
* **F55** Shadowing a MutexGuard (`let c = c.clone();` where `c` was the
  guard) does NOT drop it: the lock stays held to the end of the scope. This
  deadlocked every non-root /dev and /proc lookup in D86's first version
  (proc_info() re-locks `cred`). Scope the guard in a block instead.
* **F54** Debian's `ln` says "Invalid cross-device link" (lowercase c); PS 5.1
  `Set-Content` appends CRLF (use `-NoNewline` for fixture files). The Bash
  tool's safety check also refuses `rmdir` of directories outside the project
  (use the session scratchpad for throwaway host dirs).

* **F56** This machine runs **Sophos Intercept X** (corporate EDR; Defender is
  passive). Twice a copy of a freshly built winlinux.exe in `.harness/tmp/` was
  deleted while/after a run that spawned 100+ copies of itself in seconds
  (children fixture with fork spares); the running container then failed with
  "fork: spawn failed: Access is denied" (CreateProcess of a pending-delete
  image). The cargo-built `target/*/release/winlinux.exe` were not touched. If
  forks suddenly fail with access denied or the exe vanishes, suspect the EDR;
  run from the cargo output dir and do not copy the exe around.

* **F57** `cargo test -p docker-api` does not build `winlinux.exe` (another
  package's binary): the tests picked up a two-day-old `target/debug` one and
  failed with clap's exit code 2. The gate now sets `WINLINUX_EXE` to the
  release build; set it when running these tests by hand.
* **F58** The real docker CLI needs no Windows download: the `docker:cli` image
  (Linux docker + compose + buildx) runs inside winlinux with
  `-e DOCKER_HOST=tcp://127.0.0.1:PORT` on the host network.
* **F59** (data corruption, fixed) A fork snapshot carried the parent's shared
  file offsets as values and the child wrote them back, rewinding an offset that
  another process had advanced meanwhile. dpkg-deb then read bytes twice:
  "zstd error: Data corruption detected" on ubuntu. `Pos::restore` is a no-op
  for shared offsets now.
* **F60** argv/envp strings must be contiguous and ascending on the initial
  stack: libuv's process.title code (node, mongosh) computes the size from the
  pointers. This was the mongo crash F2b.
* **F61** `winlinux run IMAGE nats-server -m 8222` parsed `-m` as our memory
  limit; options after the image/container now belong to the command.
* **F62** Commit limit: this machine has 25 GB of commit for everything. Several
  heavy images at once (elastic, wordpress, mongo) end in Windows error 1450.
  Run them with `sweep.sh -j 2` or alone before suspecting the engine.
* **F63** msys `timeout` kills the whole process tree: "fork: snapshot failed ...
  child exit 8f" after a timeout is that, not a bug. The release exe cannot be
  rebuilt while a winlinux/dockerd process of the same worktree runs.
* **F65** A killed `winlinux-dockerd` left its containers running: the next daemon
  called them exited while they still held the published ports. Test:
  `containers_die_with_the_daemon`.
* **F66** Gate-script traps: PowerShell 5.1 drops inner double quotes in native
  arguments; ash installs SIGCHLD without SA_RESTART, so a child that exits while
  ash blocks in a FIFO open gives EINTR (correct, Linux does it too, but our
  slower process exit makes it likely): `wait` for the child first.
* **F67** The rewriter corrupted Debian 12's libgcrypt (`apt-get update` died with a
  single-step exception). A table inside .text leaves the linear sweep one byte out
  of step; `48` of `sub rsp, 0x48` was read as a REX prefix of the `mov rax,
  fs:[0x28]` behind it, and the patch started on that byte. `plan::sweep` now drops
  a REX prefix that stands before another prefix (no compiler emits that) and goes
  on at the next byte. Fault messages give the offset in the file since then.
* **F68** Windows refuses to read a file that is being replaced or deleted: image
  records are read with retries (`patient` in engine-vfs) and written by rename.
  Before, one record that went away made every image lookup fail.
* **F69** `run.json` of the previous run made an `exec` right after a restart join a
  dead process: it is deleted before each start.
* **F70** Token facts measured with a spike: TrustedInstaller as a restricting SID opens
  System32 but nothing of the user's; `S-1-15-2-1` cannot be a restricting SID (error 87);
  a restricted token does not get OWNER RIGHTS (`OW`) entries, name the user's SID;
  `icacls` cannot grant made-up SIDs, `SetNamedSecurityInfo` can; named pipes ignore the
  token's default DACL.
* **F71** Winsock does not start without its registry catalog, which only `Users` may
  read (errors 10107, 10041). The supervisor copies the keys to a volatile
  `HKCU\Software\winlinux-hklm-2-<serial>` (gone at logoff) and passes a read-only handle;
  the child calls `RegOverridePredefKey` first thing. `RegCopyTree` copies ACLs too and
  makes keys that cannot be deleted: copy values by hand.
* **F72** `CreateProcess` inside such a token fails with access denied: its software
  restriction check (`BasepCheckWinSaferRestrictions`) cannot read its key and fails
  closed. Hence the broker starts forked children.
* **F73** Who denied it? WinDbg shows it: `cdbX64.exe -p PID -cf scripts/nt-denied.cdb` prints a
  stack for each NT call that returns STATUS_ACCESS_DENIED (stdin from /dev/null).
* **F74** CI: `timeout docker run` sends SIGTERM, which a fixture that is pid 1 ignores, so
  all runs were cancelled after 20 min. The workflow now kills by container name and
  reports failures as annotations, readable without login:
  `GET https://api.github.com/repos/ArnavJade/Linux-Docker-for-Windows/check-runs/<job id>/annotations`.
* **F75** On a phone hotspot (172.20.10.0/28) no container on a bridge could resolve names:
  the DNS server's address was taken for a container (D118).
* **F76** "cannot allocate the syscall entry page" in a forked child (once in `apt-get
  install`, hundreds of forks): the parent's page was where Windows had put it, among the
  randomly placed heaps, and the child had a heap there.
* **F77** `stty size` printing an error on a fresh pty is BusyBox's own doing (0 rows count as
  an error there); GNU stty prints `0 0`. Not a bug.
* **F78** First finished run on real Linux (run 50991610029: 18 of 23 fixtures passed). A
  fixture that passes here only shows that engine and test agree. Engine was wrong:
  - SIGTSTP/SIGTTIN/SIGTTOU do nothing in an orphaned process group (no member has a
    parent in another group of the same session), e.g. children of pid 1 without job
    control (`proctab::pgrp_orphaned`);
  - root (uid 0) is exempt from RLIMIT_NPROC, also without capabilities;
  - after SECCOMP_RET_TRAP rax holds the syscall's number, not -ENOSYS
    (confirmed by run 50993543578);
  - an fd opened as /dev/tty is named /dev/tty with device 5:0 (`Pty::ctty`), not
    /dev/pts/N; seen as a hang of the `pty` fixture in run 2, confirmed by run 3.
  Tests were wrong: the first pty is number 0 on Linux (1 here); `seccomp` passed the kernel's
  struct sigaction to musl (other field order); CLONE_INTO_CGROUP on a bad fd is EBADF.
  A fixture that waits forever shows only "exit 137" in CI. CI setup was wrong:
  Docker's own seccomp profile is on by default (PR_GET_SECCOMP = 2, clone3 = ENOSYS), so
  the workflow uses `--security-opt seccomp=unconfined`.
* **F79** `s3-java` failed once in a gate: "fork: map 0x714000000+0xebe00000: errno 12", Java
  "posix_spawn failed". HotSpot's heap (likewise a non-PIE program) is at a fixed low address,
  where Windows may have put a heap or stack of the new child (about 1 fork in 1800). Now the
  header names the parent's ranges outside the arena; the child takes them before anything
  else (`mem::reserve_early`) and sets an event, or exits with 75 and the parent starts
  another (`fork::new_child`, up to 10). Proof with 512 GiB (`-e GIB=512`): a single try
  collides in 23 of 40 processes, 425 of 425 forks worked. Ranges are reserved with one call
  instead of one per 64 KiB: a Java program starting a child went from 4.7 s to 0.28 s.
  Not covered: the parent's own mmap at a fixed address (fails as if taken, HotSpot then
  picks another).
* **F64** compose `depends_on` does not wait for readiness: a client that connects
  at once gets ECONNREFUSED (as on Linux).

## 7. Open issues / TODO list (not yet tickets)

* dockerd: BuildKit features, export/import, swarm: see "Shortcuts" in
  `docs/S5-docker-api.md`.
* Sandbox limits (session 10). A hostile image can still:
  - write wrong patch plans into `plans/` for other containers (fix: the supervisor
    computes plans, or one directory per image);
  - read and change every volume, also those not mounted in it (one SID for all;
    fix: a SID per volume, added to the token of containers that mount it);
  - reach services on the host's loopback and LAN, as before (`--network none` is enforced in
    our own code, not by Windows);
  - fill the disk (no quota) and use broker memory (64 MiB per request, no thread limit;
    the supervisor is outside the job);
  - make junctions in its own directory: with Windows Developer Mode dockerd (`cp`,
    `commit`) could be led to other files. Not tested.
* `-m 64m` is too small for a shell pipeline: the forked child runs out of memory
  (same without the sandbox; what each process commits is not measured yet).
* Disk use: `plans/` and what crashes leave in `tmp/` are never collected (blobs are: D117).
  dockerd prunes blobs only while no container runs.
* apt/dpkg installs are still slow: process start and fork, not the rewriter (D109).
* Cosmetic: `io_setup (206)` ENOSYS (nginx, mysql) and `rseq (334)` warnings.
* Registry: no credential support, no retry/resume of downloads.
* Upper inode mtime/size are not updated on write (size measured on disk).
* Linear-sweep rewriting can mis-decode data embedded in text (rare with
  gcc/clang output); a wrong patch would corrupt data. Mitigation idea: only
  patch sites reachable from symbol starts (recursive descent) when symbols exist.
* Overlay root inode mtime shows 1970 when the layer tar has no `./` entry.
* `fstat` on `/proc/self/fd` listing misses the directory fd itself (cosmetic).
* Mount points (/proc,/dev,/sys) only work if the image has those directories
  (all tested images do); make `is_mount` match before lookup if one doesn't.
* Shared-memory gaps: see D24 (MAP_SHARED|MAP_FIXED, shrinking a mapped file,
  shared mremap growth). Cross-process futex wake latency is up to 2 ms
  (polling); a named-event-per-word scheme would remove it if postgres needs it.
* (done, D36) mkfifo. (done, D37) process groups/sessions.
* **Known gaps that WILL bite (session 3 list — check here first when a real
  program misbehaves):**
  - Exceptions still dispatched on the guest stack (F27): ud2 syscall
    fallback sites, fs: sites the rewriter could not expand (VEH FS repair),
    and real guest faults. A Go program that relies on nil-pointer panics
    (SIGSEGV -> runtime.sigpanic) or a JIT that traps on purpose can still have
    a neighbouring goroutine stack overwritten. Fix idea: in the VEH, switch to
    a per-thread host stack before calling anything big (the exception record
    itself is already written by then, so this needs Windows' behaviour
    measured first), or make the ud2 fallback rarer (bigger stub windows).
  - (session 7) job control D72, fs: scratch save D71, EFAULT-safe copies D73,
    fd identity across fork D74, writable /dev D75, rlimits D76 are done.
  - (fixed in session 4, D35) pipe-read EINTR and SA_RESTART. Still open:
    blocking pipe *writes* (pipe full) and AF_UNIX reads are not interrupted.
  - kick gives up after 50 x 1 ms Retry passes (D30); the signal then waits
    for the next syscall return.
  - ITIMER_VIRTUAL/PROF count wall time, not CPU time; SIGEV_THREAD_ID is
    delivered process-wide (D29).
  - epoll/eventfd/timerfd/signalfd are inherited as copies, not shared (D41).
  - (fixed, D42) file offsets shared across fork. Dir (getdents) positions
    are still per process.
  - SIGIO/F_SETOWN are not delivered (FIOASYNC accepted silently).
  - fs: stub overhead ~2.8x on fs:-heavy loops (D31).
  - F31 root cause (redb MultiWriter commit hang across processes) is not
    isolated; D33 serializes all upper-layer transactions as a defence. If a
    container ever hangs with a process inside redb, look here first, and
    consider replacing multi-process redb access by a per-container metadata
    server process.
  - Fork is still CreateProcess + full snapshot (~90 ms); a fork racing with
    other threads that mutate memory copies a torn view (POSIX only promises
    the forking thread's state, so this is legal but can surprise).
  - epoll readiness is still polled (1–10 ms backoff), not event-driven.
  - Cosmetic: extra blank line after ^C at an interactive prompt (§2).

## 8. Session log (append-only)

### Session 1 (2026-12-18)
* Read design doc fully. Probed toolchain; found no MSVC; switched to gnu.
* Ran CPU probes (F1–F3).
* Built engine-abi, engine-vfs, cli-runner (Stage 0). Hit and fixed the
  raw-dylib/llvm-dlltool crash (F4).
* Pulled alpine:3.20, debian:bookworm-slim, node:22-alpine successfully.
* Built engine-cpu (S1-01..03, commit e85f623): memory manager, ELF loader,
  enter/exit trampoline, VEH (FS repair verified, F6), rewriter; 6 cpu tests.
* Built engine-syscalls + `winlinux run` (S1-04, commit 9b96d9e). Fixed F7.
  Added `tests/fixtures/sys_basic.rs` + `engine-syscalls/tests/run_fixtures.rs`.
  `init.ps1 -Stage 1` => ALL GREEN with real alpine + debian images.
* S3-04 fork/pipes/wait (commit ac9a99c), fixture `fork_pipe.rs`,
  `init.ps1 -Stage 3` => ALL GREEN.
* S2-02 threads/futex, S2-03 signal delivery, S3-01 epoll/eventfd, socketpair
  (commit a875e58). Fixtures `threads.rs`, `signals.rs`. node:22-alpine runs.
* S3-02 Winsock sockets, DNS files, credentials, mkdir EEXIST (commit
  1b58e0a). Fixture `net.rs`. apk/apt/curl/wget/node http/python verified.
* Started S2-01 shared memory (uncommitted; see §2a). Session ended by the
  user's request at this point (context/session limits).

### Session 2 (2026-12-18)
* Built and verified session 1's uncommitted S2-01 work. `mp.Value` and
  `mp.Queue` across processes worked at once. `mp.Pool` hung at shutdown,
  diagnosed with the new strace entry lines (F21) as F20. Switched guest pipes
  to overlapped named pipes (D25).
* Added `memfd_create`, F_ADD_SEALS/F_GET_SEALS (accepted, not enforced).
* Fixture `tests/fixtures/shm.rs`; gate steps `s3-shm-fixture`, `pull-python`,
  `s3-python-mp-pool`. `init.ps1 -Stage 3` => ALL GREEN. Commits d7afde4,
  757a962.

### Session 2, part 2 (2026-12-18)
* S3-03 AF_UNIX (D26, F23): `unix.rs`, fork per-file encode/decode refactor
  (`encode_file`/`decode_file`, also used by SCM_RIGHTS), FileKind::SockPair
  replaced by FileKind::Unix. Fixture `unix.rs` + gate step `s3-unix-fixture`.
  `init.ps1 -Stage 3` => ALL GREEN. Commit 081d62c. Verified with python,
  node, asyncio, redis (see §2).

* S3-03 part 2: console tty (D27), commit after 081d62c ("host console as
  the container tty"). Gate ALL GREEN.

### Session 3 (2026-12-18)
* User verified the interactive console shell (see §2). 
* S2-04/S3-01 timers (D29): `timer.rs`; alarm/setitimer/getitimer, timer_*,
  timerfd, signalfd; system-wide monotonic clock.
* S2-03 cross-process signals (D28): `sigbox.rs`; busybox `timeout` fixed (F25).
  Hit and fixed F24 (net fixture regression from an Arc held by the listener).
* Fixture `tests/fixtures/timers.rs` + gate steps `s3-timers-fixture`,
  `s3-busybox-timeout`, `s3-coreutils-timeout`. `init.ps1 -Stage 3` => ALL
  GREEN (31 steps).

### Session 3, part 2 (2026-12-18)
* S2-03 remainder: async signal injection by RIP redirect (D30), per-thread
  signal state + thread registry, tgkill to own threads.
* Chasing Go toolchain crashes found F27 (exceptions run on the guest stack);
  fixed by rewriting fs: instructions (D31) with fixed TLS slots 62/63 (fork
  children run copied stubs). engine-cpu tests `interrupt_stops_spinning_guest_and_resumes`,
  `fs_operand_forms_rewritten`; `fs_base_survives_preemption` now asserts 0 VEH repairs.
* wait4/waitid interruptible + WNOWAIT (D32, F28).
* Go build hunt (golang:1.23-alpine, `go build` of a 30-line program): fixed in
  order EPOLLET spin (F33, D34), fork handle inheritance races (F30), redb
  multi-process hang defence (F31, D33), fork vs blocking-read `pos` deadlock
  (F32). Wrote `scripts/stackscan.ps1` (F34) to find the last one.
  Result: `go build` + run of a program with spinning goroutines and
  runtime.GC() works, ~27–30 s cold (3/3).
* Gate steps `s3-trap-wait`, `s3-alarm-spin`; fixtures `timers.rs` §8–9,
  `fork_pipe.rs` fork-during-blocked-read; engine-vfs test
  `upper_layer_gate_two_handles_many_threads`.

### Session 4 (2026-12-18)
* Baseline `init.ps1 -Stage 3` ALL GREEN at 3f5e904.
* D35 interruptible pipe reads + SA_RESTART + ignored-signal discard (945d852),
  fixture `restart.rs`, gate `s3-restart-fixture`. Go build smoke still OK (29 s).
* D36 mkfifo (4166ffc), gate `s3-fifo`.
* D37 process table / groups / sessions / real /proc (f273e83), gate
  `s3-pgroup-kill0`. Verified with python `start_new_session` + `os.killpg`,
  `setpgid`, `setsid` EPERM for a leader, busybox `ps`/`pgrep`.

* Netlink, SIOCGIF*, /proc/net (c2adfaf, D38), gates `s3-ip-addr`,
  `s3-node-ifaces`. nginx prefork + accept lock (8381aec, D39), gate `s3-nginx`.
* File ownership by euid, SysV shm, fallocate, epoll/eventfd/signalfd/timerfd
  inherited across fork (D40, D41): postgres:16-alpine passes the Stage 3 exit
  gate (`s3-postgres`); redis BGSAVE gate `s3-redis-bgsave`.
* D42 shared file offsets across fork/SCM_RIGHTS, gate `s3-shared-offset`;
  postgres now logs cleanly with a plain `>` redirect.

### Session 5 (2026-12-19)
* Audit: `ISSUES.md` inventory (shortcuts, Linux mismatches, bugs) and five
  research reports in `docs/research/` (subagents; read-only, untested claims
  marked [verify]/[spike]).
* D43 advisory locks + fsync (0c936f5), gate `s3-locks-fixture`; sqlite with 3
  forked writers x 150 transactions = 450 rows, integrity ok.
* Commit 363a995 (Stage 3 gate ALL GREEN, 46 steps): D44 sched/EPERM/pipe-size/PDEATHSIG, D45 I/O wave 0, D46 nonblocking pipe
  writes, D47 atomic O_APPEND, D48 capabilities, D49 exec de_thread, D50
  SI_TKILL/SIGCHLD/fork freeze. Checks (python scripts in `.harness/logs/`:
  w0.py, pipefull.py, execthr.py, sigs.py, forkrace.py): select/UDP iovec/
  MSG_WAITALL/SHUT_RD/sendfile EAGAIN/unix empty send; pipe fills to 65536 then
  EAGAIN, POLLOUT false when full, SIGALRM -> partial 8192; capget v1/v3/bad;
  exec from a thread with 2 spinning threads -> pid 1, Threads 1; glibc
  setuid with 3 threads in 0.02 s; tini-style sigtimedwait(SIGCHLD) < 1 s;
  150 forks during an mmap/munmap loop -> 0 failures.

### Session 6 (2026-12-19)
* Four parallel streams (subagents, one git worktree each), merged one by one
  with a Stage 3 gate on each merged tree (50 then 58 steps green):
  process (B-G5/6/7/8/9/10/11/18/23 -> D51-D55, fixtures children.rs,
  futex_ops.rs), memory/CPU (B-G4/D-G24, D-G3/4/5/9/13, D4/D5 -> D56-D60,
  fixtures sigstress.rs, memadv.rs, engine-cpu mem_tests), VFS (C-G1/2/3/6/7/14
  -> D61-D64, overlay race tests, scripts/fs-races.sh), containment (runcfg,
  rlimits, rusage, /proc, /dev/tty -> D65-D69, 6 `ef-*` gate steps).
* Measured: upper-layer commit 4.9 -> 0.8 ms; madvise(DONTNEED) of 1 GiB 7 ms;
  ~10/3000 tgkills corrupted a register before the stub guard.

### Session 7 (2026-12-19)
* F44 root cause + fix (D70), fs: scratch slot in signal frames (D71), job
  control (D72), EFAULT-safe host copies (D73) — each with a fixture that
  fails on the old build. Gates ALL GREEN at f5fda03 (58 steps) and 5664ca9
  (60 steps).
* Three Sonnet workers in worktrees: C-G5 (D74), writable /dev (D75),
  rlimits (D76); merged into main (93f05c6, fce0642, 744b478) with conflict
  resolutions in fork.rs (lock description adopt after handle decode),
  vfs.rs (console rules kept + dev_dir()), init.ps1. F51: two workers were
  based on an old commit.
* `--user` rules checked against moby source (F49). Worker findings F48, F50.
* Merged-tree Stage 3 gate at 744b478: ALL GREEN (66 steps).
* F48 fixed (D77); upper-layer crash-recovery test added (§4 after D77).
* F50 fixed (D78); A13 splice family (D79).
* Batch-2 workers: pidfd/clone3 (D80) and inotify (D81) merged; snapshot file
  kind collision (both used 13) resolved by renumbering inotify to 14.
* Stale container sweep (D82: 308 leaked dirs / 431 MB). C1 DAC checks part 1
  (D83). Unlink crash-consistency bug + crash-test timing fixed (D84). C4 bind
  mounts merged (D85) with modes 0777 for C1. Gate ALL GREEN, 80 steps.
* C1 part 2 (D86), C7 (D87); Java + MariaDB 11.8 work after D88/D89.
  Gate ALL GREEN 82 steps before the s3-java step was added (that step was
  checked by hand only: rerun the full gate first next session).

### Session 8 (2026-12-19/20)
* Baseline gate at b79ab1b ALL GREEN (84 steps). E1/S3-03 software ptys (D90),
  warm fork spare (D91), uninterruptible snapshot writes (D92: the
  "fork: snapshot failed: errno 4" seen in s3-mariadb, apt/dpkg, mongo).
  Gate ALL GREEN 87 steps -> dc5e5d2.
* Parallel workers (Sonnet, worktrees): S4-01 job-object limits (merged
  07cb256, D93); S5-01 dockerd (merged f1f7f95, D96; its gate runs were
  disturbed by machine load and by the D92 bug, the docker-api integration
  tests pass after the merge); 22-image compatibility sweep (report in
  `.harness/sweep/REPORT.md`, untracked scratch dir).
* Sweep fixes: ruby (D94), BEAM fork (D95), Erlang ports/System.cmd (D97),
  cargo/rustc (D98), seccomp + pacman (D99). Debug tools: VEH trace +
  faultcatch (D94). F56: Sophos EDR deletes copied winlinux.exe files.
* Not done from the sweep: haproxy chroot (F6, non-fatal: needs a per-process
  root in path resolution), influxdb madvise ENOMEM (F7, intermittent, not
  reproduced solo), mongo host crash (F2b, untested after D94-D99).
* Final gate not recorded in session 8; session 9 ran it: stages 1-4 ALL GREEN,
  `s5-dockerd-tests` failed only because it ran a stale `target/debug/winlinux.exe`
  (F57).

### Session 9 (2026-12-20/21)
* Fixed what session 8 left: the stale-binary gate failure (F57), mongo (F60),
  influxdb (D106), haproxy chroot (D103), corrupted dpkg reads (F59).
* New: `winlinux exec` (D100), `-t` over pipes (D101), bridge networks and `-p`
  (D102), port registry (D105), dockerd networking and DNS (D107), capability
  checks for uid/gid changes (D108), sharded gate (D104).
* One Sonnet worker (worktree `agent-a0ca45fca2398f72a`, merged): dockerd exec,
  tty, images, events, networks, volumes, cp, top, stats, restart policies,
  healthchecks. Checked with the real docker CLI 29.10 and compose 5.8.
* Image sweep (`scripts/sweep.sh`, 40 images; minio dropped because Docker Hub
  answers 401 for it): all 40 pass on the build with the
  plan cache (5ed5365). Four of them needed a second start of the script: Docker
  Hub answered 429 to `pull`, so the script now uses images that are on disk.
* Gate `-Stage 5` at 0c19729: ALL GREEN, 113 steps. Three red runs before it:
  `publish` unit test (used unregistered ports), two daemons giving out the same
  address (now reserved, D107), containers outliving a killed daemon and holding
  their ports (now a kill-on-close job, F65), and two gate-script faults (F66).
* Then the dockerd gaps: volumes/tmpfs (D110), build/load/save/commit (D111), restart
  policies after a daemon start (D112), and the rewriter fix F67. Gate `-Stage 5` at
  5b8efed: ALL GREEN, 115 steps. Sweep with that code (8dd2c12, same crates): 41 of
  41 images pass, now with `apt-get install` on Debian 12.

### Session 10 (2026-12-21/22)
* Baseline first: gate `-Stage 5` at 9a2cba0 was ALL GREEN (115 steps).
* CI: the Linux reference runs never finished (F74). With the fix the first run ended in 3
  minutes and found 5 failing fixtures; the second had 3 left, each at a later line. Together 4 engine
  bugs, 3 wrong tests, 1 setup mistake (F78). Run 50997223649 (4428a95): all 24 fixtures
  pass on Linux, so every fixture now gives the same result there and here. WinDbg (`cdbX64.exe`, 10.0.29708) works from the shell and found
  why `CreateProcess` fails under the token (F72, F73).
* S4-02/S4-03 sandbox: spike first (token, Winsock, process start), then
  sandbox.rs, broker.rs, supervise.rs (D113-D115, F70-F72). All 25 fixtures give the same
  result with and without it. `supervise::tests::confined` runs itself inside a sandbox
  and tries plain Win32 calls: win.ini, the user profile, this repository, another container's
  directory, HKCU, the supervisor process, starting cmd.exe and dockerd's pipe are all
  refused. With the job check in broker.rs switched off the test fails, as it should.
* Holes found by reviewing it as an attacker: pid reuse at the broker, a job object made in
  advance by another container, dockerd's open TCP port (D116).
* Regressions found by comparing with `WINLINUX_NO_SANDBOX=1`: the host's DNS server and the
  adapter list (both now come from the supervisor).
* Fixed on the way: bridge networking on a 172.16/12 LAN (D118, F75), a rare crash of forked
  children (D119, F76). New: `winlinux prune` (D117).
* Image sweep (41 images, `-j 2`): 38 passed at once. `elastic` passed alone (151 s with the
  sandbox, 163 s without; limit 200 s, so it fails when another heavy image runs beside it).
  `ubuntu` failed once on F76, then on DNS ("Temporary failure resolving") and an empty
  answer from curl; `wordpress` answered HTTP 200 later than curl's 5 s limit (its page calls
  api.wordpress.org). During these the laptop was on a phone hotspot and then changed to
  another WiFi. On the new network both passed (124 s, 77 s of 90 s). The DNS failure was
  not reproduced, so an engine cause is unlikely but not excluded: if it comes back on a
  steady network, run `--strace` on it.
* Test race fixed: `mem_tests::residency_and_sync` failed about 1 run in 200 (another test
  mapped into the hole it had just made); 0 in 200 since the tests take turns.
* A gate failure of `s3-java` was a real, rare bug and is fixed (F79); new gate step
  `s3-forklow-fixture`.
* Gate `-Stage 5` on the final code: ALL GREEN, the baseline's steps plus that one.

## 9. How to continue (instructions for the next agent)

0. Check §2a for uncommitted work in progress (none at the end of session 10).
1. `git log --oneline -n 10`, read §2 status + §7 open issues + latest §8 entry.
2. Run `powershell -NoProfile -File scripts/init.ps1` (fmt, clippy, fixtures,
   unit tests). It must print `ALL GREEN`. Fix regressions first.
3. Pick the first ticket in §2 that is not DONE; read its design doc section
   (§5 Stage N) and `.harness/feature_list.json` entry.
4. Keep tool output small: redirect long logs to `.harness/logs/`.
5. After finishing a ticket: run the gate, commit (`feat(S1-03): ...`), update
   §2, §4–§8 of this file and the ticket's `passes`/`verified_commit` in
   `.harness/feature_list.json`.
6. Debugging a guest: `winlinux run --strace IMAGE CMD` prints every syscall;
   `WINLINUX_WARN=1` lists unimplemented ones; guest faults print the VMA name
   + offset of both the fault address and RIP (map the offset with
   `llvm-objdump -d` from `rustup component add llvm-tools`, binary under
   `%USERPROFILE%\.rustup\toolchains\*\lib\rustlib\*\bin`).
7. Recommended next order (after session 10): look at the Linux CI run after each push (F74, F78);
   the sandbox limits in §7 (volume SIDs, plans); A1 event-driven readiness; isolation
   between bridge networks; S6-03 conformance runs (LTP/gVisor); S5-04 containerd shim.
   Sandbox debugging: compare with `WINLINUX_NO_SANDBOX=1`; if only the sandbox fails, F73.
   New code that opens a Windows object by name, a file outside the store or a system
   service must work under the token: think of `shared()`/`private()` or a broker request.
   Older items: restart_block remaining time, console Ctrl-Z -> SIGTSTP, B2
   ChildTable, D-G1/2 placeholder views. Durability needs real hardware (D64).
   Regression check for real programs: `bash scripts/sweep.sh [-j N] [NAME...]`
   (logs `.harness/logs/sweep-NAME.log`; mind F62).
   Debugging a hang: `scripts/stackscan.ps1 -ProcessId <pid>` (F34) on each
   winlinux.exe of the container, plus `--strace` entry lines (F21).
   Fork perf idea: keep a pre-spawned idle `__fork` child warm.
   Add a fixture per feature in `tests/fixtures/` and extend `run_fixtures.rs`.

---

## Session 11 (2026-12-22): sandbox limits (S4-03 rest)

**Decisions**
* **D120** One SID per volume and access: `S-1-9-2003791467-3-<hash of its directory>` may write,
  `-4-<hash>` may read. The token of a container holds only the SIDs of its own mounts; `exec`
  copies them from a running process of the container. The old grant "all containers" is revoked on
  the first use of a volume. A `:ro` mount of an EMPTY volume still gets the write SID, because
  Docker fills it from the image.
* **D121** The supervisor computes the rewriter's plans (broker request `plan`: code and jump
  targets in, plan out). `plans/` is read-only for containers, so nobody can plant a wrong plan. Its
  decoder runs on hostile bytes outside the token, but it is safe Rust, takes one request at a time
  and stops at 8 Mi kept instructions and 4096 stored plans per container. The analysis became twice as
  fast on the way (24.8 s -> 10.7 s on 400 real ELF files, identical plans).
* **D122** Broker: 256 MiB in flight for all requests of a container together, 4096 connections.
* **D123** Size limits have two halves. In the engine (`quota.rs`): a page counter in a named section,
  ENOSPC at the write, `statfs`/`df` with the real numbers; this is for honest programs. In the
  supervisor: it measures the directory and kills the container (137) well above the limit; this is
  for hostile ones. `--tmpfs /p:size=`, `--storage-opt size=`, and the same fields in the API. Store
  marker is now `sandbox-acl-2`.

**Findings**
* **F80** A named section loses its NAME when the last handle closes, even while a view is still
  mapped. Forked children then counted in a section of their own. Keep the handle.
* **F81** `icacls` cannot grant to a SID it cannot map to an account; use our own `sandbox` calls.
  In Rust `dir.join("a:hidden")` (a named stream) replaces the whole path, because `a:` is a drive.
* **F82** Only `commit`, the opening of a layer and the `keep` marker touched a container's files from
  outside the token; `docker cp` runs `tar` inside. All three now refuse links (`sandbox::open_in`).

**Known limits**: a hostile program can hide deleted files it keeps open from the hard limit; holes in
files count as data; tmpfs without `size=` has no limit of its own; statfs of a bind mount shows the
store's disk; `--shm-size` is ignored.

**Checks**: `init.ps1 -Stage 5` ALL GREEN with the new steps `s4-tmpfs-fixture`, `s4-storage-opt`. Not
tested: planted file symlinks (creating one needs a right this machine does not give).

## Session 11, part 2: event-driven waiting (A1, B5, B16)

**Decisions**
* **D124** One module for all sleeping (`waiter.rs`): an auto-reset event per thread
  (`ThreadSig.wake`), a list of waiters per open file, `WaitSet` for one blocking call. Rule: register,
  check again, sleep; every wake-up may be spurious. Signals set the thread's event, so nothing waits in
  slices any more. Sockets: AFD poll requests. Pipes: a pending zero-byte read. Timers: a high-resolution
  waitable timer. Kinds without a source are looked at every 10 ms.
* **D125** Each socket in an epoll instance has a request of its own that stays pending between calls
  (`SockPoll`) and sets one event of the instance. One request for all sockets took 2.1 ms with 2000
  sockets, WSAPoll 5 ms, now 0.3 to 0.6 ms and nothing per call.
* **D126** Futexes between processes (`futex_shared.rs`): a named table per container with 4096 slots and a
  named event per slot, key = offset of the word in its section. A wake takes all waiters of the key,
  because two sections can share an offset. The word is still looked at every 50 ms, for wakers in other
  containers (a file on a volume). Round trip between two processes: 13 us (was 2 ms and more).

**Findings**
* **F83** AFD poll works under the restricted token on a handle opened as `\Device\Afd\Winlinux`. A
  zero-byte overlapped `ReadFile` on a pipe completes on data and on end of file, takes nothing, and
  does not lower the writer's `WriteQuotaAvailable` (a read with a size does, F35).
* **F84** CPU clocks (`CLOCK_PROCESS_CPUTIME_ID`, thread clocks, `pthread_getcpuclockid`) returned the time
  of day clock. Now they count CPU time, in steps of 15.6 ms.
* **F85** A FIN alone is EPOLLIN | EPOLLRDHUP, not HUP. HUP comes on a reset, or when both directions are
  closed. The old code reported HUP too early.
* **F86** Holding the `Arc<OpenFile>` of a pipe or socket during a wait delays its close, and the peer's EOF.

**Known limits**: >61 pipes in one wait: every 10 ms; a write-only pipe notices a gone reader within
200 ms; HUP from our own `shutdown()` reaches a thread that already waits only with its next wake-up; new
data on top of unread data is no new edge for EPOLLET (except eventfd); clock ids of other processes: EINVAL.

**Checks**: fixtures `epoll` (new), `futex_ops` and `timers` (extended), `init.ps1 -Stage 5`.

## Session 11, part 3: isolation between bridge networks (A16)

* **D127** winlinux-dockerd publishes the networks of each running container in a named section
  (`bridge.rs` `Members`, by address) and changes it on `network connect`/`disconnect`. `connect` and
  `sendto` compare the lists of both sides: no common network gives EHOSTUNREACH at once (Docker drops the
  packets, the caller waits for minutes). A container without a list (`winlinux run`) is in the network of
  its /16. `--internal`: ENETUNREACH to the outside, the gateway stays reachable, as in Docker. The check
  runs in the sender's engine, so it does not stop a hostile container.
* **D128** A port bound on a container's 127.0.0.1 is marked in its registration (`ports.rs`); other containers
  and `-p` get "connection refused", as in Docker.
* **F87** A process inside a container cannot kill pid 1, also not with SIGKILL (real Linux and we agree):
  `docker run IMAGE timeout -s KILL 5 sleep 100` never ends early. Put a shell around it.

**Checks**: docker-api test `networks_are_isolated` (two networks, one shared container, names, addresses,
private ports, connect/disconnect while running), `init.ps1 -Stage 5`.

## Session 11, part 4: races that the faster waiting showed

* **D129** A syscall that returned EINTR is done again when no handler runs on its thread (a stop signal, or
  another thread took the signal), as Linux does (`signal::redo`). `signal::deadline` keeps the time at which
  the call gives up, so repeated signals or SIGSTOP/SIGCONT do not make a sleep longer.
* **F88** A pidfd was readable before the child's watcher had stored the exit code: `waitid` said EAGAIN (or
  0 with WNOHANG) in 7 of 60 runs. `fork::wait` now waits for the watcher when the process is already dead.
* **F89** `race_copy_up_no_lost_writes` failed in 9 of 40 runs, and nothing was lost: `writeln!` on a file makes
  three writes, so lines mixed. The test now makes one write per line.
* **F90** A gate runs each fixture once and misses races of a few percent. All fixtures 40 times with
  `xargs -P 4` (9 minutes) found F88's neighbours: the EINTR above, a wrong count from FUTEX_WAKE between
  processes, and `forklow` when Windows sits on its fixed address (F79; it now tries three places).

**Checks**: `restart` fixture extended (fails on the old engine with 1500 ms), 640 parallel runs of
`futex_ops`, `forklow`, `pidfd`, `restart` without a failure, `init.ps1 -Stage 5` ALL GREEN.

## Session 11, part 5: registry logins

* **D130** (F5) `creds.rs`: `winlinux pull` reads `%USERPROFILE%\.docker\config.json` (`auths`, `credHelpers`,
  `credsStore`); the daemon takes `X-Registry-Auth`, `X-Registry-Config` (build) and answers `POST /auth`
  (`docker login`). Basic, bearer and refresh tokens; a password goes only to an https token server.
  429, 5xx and lost connections are tried 6 times (`Retry-After` up to a minute); a broken blob goes on with
  `Range`. Registries on localhost/127.x use http, as with Docker.
* **F91** A process of ours now starts in 4 to 15 ms, not in 106 ms (D91). Cause unknown: Windows or the virus
  scanner changed, not our code. Do not build a larger pool of spares because of the old number.

**Checks**: `registry_tests.rs` (a small registry that wants a login, says 429 and breaks the transfer),
pulls from Docker Hub and mcr.microsoft.com. Not tried: a real private image, real credential helpers.

## Session 11, part 6: SysV semaphores and message queues

* **D131** (A15) `sysvipc.rs`: one named section + mutex per container holds 128 semaphore sets (8192 semaphores),
  2048 undo entries and 128 queues (64 KiB each, committed by `msgget`). Blocked calls wait in the futex table
  under keys with bit 62 set, so nothing polls (a look every 500 ms finds processes that died without a parent).
  `SEM_UNDO` is applied by the parent's watcher before the child counts as dead. A named object dies with its
  last handle, so its creator gives a handle to the container's init (`keep`); SysV shared memory uses the same
  and now outlives its creator. Missing: `MSG_COPY`, POSIX queues.
* **F92** CI: the Windows runner does not install the toolchain of `rust-toolchain.toml` by itself; cargo ends with
  code 1 after a second. The workflow installs it.
* **F93** `children` failed once on real Linux: any thread may take SIGCHLD, so a spinning thread ran the handler
  late. The spinners block it now.

* **F94** `docker compose` hung once in a gate, and in 3 of 100 runs with `GOGC=1`: `epoll_wait` with timeout 0 never
  returned, so Go's garbage collector waited forever. `Unix::poll` took the hello message of a new connection
  without the readers' lock; a thread that received at that moment got the hello, and the read in `poll` waited (or
  took a data message away). Now `drain_hello` needs the lock and keeps what is no hello, and a nonblocking read
  is cancelled if it does not complete at once (`pipe::Wait`), which also covers two processes on one pipe.
  How it was found: SIGQUIT makes a Go program print its goroutines; `GOGC=1` makes such races frequent; `--strace`
  hid it, a table of each thread's current system call showed it.

**Checks**: fixture `sysvipc` (as init and as a child), 100 of 100 in the stress run; fixture `unix`
(`poll_while_receiving`) hangs 3 of 3 times on the old engine; 400 runs of compose with `GOGC=1` without a hang.

**First LTP run** (4dc8b88, before SysV IPC): 550 of the 967 tests that pass on Linux pass in winlinux; list in
`docs/research/LTP-first-run.md`. `init.ps1 -Stage 5` ALL GREEN on the final code of parts 5 and 6.

* **F95** How F94 was hunted, with the wrong turns. (1) The API of the gate's dockerd showed no exec and no
  connection: the client hung, not the daemon. (2) A second process with one thread looked guilty; it was the
  spare for fork. (3) `kill -QUIT` through `winlinux exec` printed the goroutines: "stopping the world", and no other
  goroutine running. I took that for a lost futex wake and read `futex.rs` and `waiter.rs` for nothing. (4) Compose
  with `GOGC=1` reproduced it in 3 % of runs. (5) 48 runs with `--strace` did not: it changes the timing. (6) A
  temporary slot per thread (number, arguments, time of the current system call), printed after 12 s, showed
  `epoll_pwait(.., timeout 0)` stuck in both hangs looked at. `scripts/stackscan.ps1` was there and not used; it
  reads the stacks of a hung process, so it is the first thing to try next time.
* A `taskkill /F` from Git Bash does nothing: MSYS turns `/F` into a path. Output sent to /dev/null hid that, and
  the exe could not be rebuilt. Use PowerShell `Stop-Process -Id`.

## Session 12 (2026-12-23), stopped by the user

Nine agents in parallel, each in a worktree; none of their branches is merged. Their reports, word for word:
`docs/research/session-12-reports.md`; summary and merge order: `HANDOFF.md` §11. Decisions get D numbers when they are merged.
The lead changed the CI (LTP on 10 runners, reference cached, failure texts as annotations) and fixed F96.

* **F96** `sigaltstack01` passed in one CI round and failed in the next on the same engine code: "alt. stack is not within the
  alternate stk boundaries", then SIGABRT. The signal frame held the whole XSAVE area. With AMX that is about 11 KB, more
  than the usual alternate stack of 8 KiB, so the frame overwrote the heap below it. Linux leaves AMX out unless a program asks
  for it. Now `cpu::frame_xsave_size()` does the same, a frame that does not fit is refused, and AT_MINSIGSTKSZ tells the
  real size (it said 2048). Read from the code: this machine has no AMX, so it was not reproduced; the CI titles name the CPU now.
  First guess, wrong: a race in `kill` to oneself; the test waits for its handler. Second guess, wrong: caching CPUID in
  `cpu::run` would make system calls faster; `dd bs=1` took 2.0 us per read and write before and after, so it was taken out.
* **F97** `pipeio_4` failed in one round only: "data error on byte 96, sz= 4090". `pipe::write_any` cuts a write to the free space, so
  blocks below PIPE_BUF of several writers mix; 65536 mod 4090 = 96. Fixed on `s12-pipes`, still in `s12` and `main`.
* **F98** From reading, not reproduced and not fixed: `-v C:\file:/etc/hosts` overwrites the user's file on the host, because `put_file`
  runs after the bind mounts (CLI and dockerd).
* **F99** An executable file mapping costs 10 to 40 ms on this machine against 80 us for a plain one (virus scanner suspected).

**Checks:** quick gate ALL GREEN on `fa307b8`; on `6f17dd9` clippy and the tests of engine-cpu and engine-syscalls. Fixtures on real
Linux all pass at `a162507` and `3dd11cb`. LTP: 575 and 577 of 967. `sysinfo01` (uptime one second behind) and `umask01` (timeout)
also changed between the rounds; causes not looked at. Not run: `-Stage 5`, the CI results of `6f17dd9`, `16f07ea`, `76282ba`.

## Session 13 (2026-12-23): merging session 12, then on

The lead merged and fixed containerd, gvisor and memory; agent A mqueue, sockets, procs; agent B files and pipes.

* **D132** (memory, S6-03) Shared mappings are views at any 4 KiB page (placeholders), private memory stays as it was. Views are
  never made extendable (`NtMapViewOfSectionEx` could do that): on small files Windows left the pages behind the end of the
  file readable and writable, so a write past EOF gave no SIGBUS and was lost. The part behind EOF is a placeholder;
  `fault_in` maps it when the file has grown. `MREMAP_DONTUNMAP` of private file mappings gives EINVAL, as before Linux 5.13:
  V8 (deno) uses it for its embedded code and compares the bytes afterwards, and we cannot keep the source readable
  with the rewritten code in both places.
* **D133** (D7) SysV shared memory lives in the locked tables of `sysvipc.rs` (4096 segments). `rows` says which process has what
  attached: written by shmat, shmdt, munmap, mmap(MAP_FIXED) and exec (`sync`), by the parent for a forked child, removed by the
  parent's watcher at exit, and for orphans by the next caller (`prune`). IPC_RMID marks the segment (`SHM_DEST`) and the last
  detach destroys it. nattch counts attachments; Linux counts VMAs, so a partial munmap differs. `/proc/sysvipc/{shm,sem,msg}`.
* **D134** exec checks the program and its interpreter (`elf::check`) before the old image is gone: a broken file gives ENOEXEC (a broken
  interpreter ELIBBAD) to the caller, where it killed the process before. PT_LOAD segments may be in any order.
* **D135** (rewriter) A direct `call` at the end of a patch window pushes its real return address (`push imm32; mov [rsp+4], imm32;
  jmp`), not one in the stub: C++ exceptions, Go's stack scans and backtraces look it up. An indirect call is never moved, and
  `call/jmp fs:[..]` is left to the exception path, since the scratch register was restored too late there.
* **D136** (containerd) The snapshotter's pipe is `\\.\pipe\winlinux@snapshotter`. Go's gRPC sends the address percent-encoded as
  `:authority`, and the `http` crate allows `%` only before an `@`; without it every call failed with PROTOCOL_ERROR.
* **F98 fixed**: reproduced (`-v C:\h:/etc/hosts` replaced the user's file by our text). `put_file` now leaves everything below a
  host mount alone, so the container sees the user's file, as with Docker. Gate step `s3-bind-hosts`.
* **F96 confirmed**: `sigaltstack01` passed in round 3 (`6f17dd9`), also on the runner with AMX (Model 207).
* **F100** Linux runners have 5-level page tables: `1 << 47` is a valid address there. Use `1 << 60` in fixtures for "invalid".
* **F101** iced calls `syscall` a `FlowControl::Call`; ask `is_call_near()` before `near_branch_target()`, which panics else.
* **F102** The `unix` fixture "hung" once in `poll_while_receiving` on `s12` + memory. Not a race: its 20 s limit for all rounds together was
  too short on a loaded machine (64 instrumented runs, no stuck round). The watchdog now counts per round.
* **F103** An AIO poll that had to wait reports the whole wake-up mask (POLLIN | POLLRDNORM) on Linux; one that was ready at once only
  what was asked for.

**LTP rounds** (tests that pass, of 967): `a162507` 575, `3dd11cb` 577, `6f17dd9` 576 (tgkill01 and umask01 timed out),
`787b153` 598, nothing lost. New: madvise02 madvise10 mincore02 mincore03 mlock05 mlock201 mlock203 mmap03 mmap04 mmap06 mmap08
mmap09 mmap20 mprotect01 mremap01 mremap03 mremap05 mremap06 mseal01 mseal02 munlockall01 tgkill01.
**First gVisor round** (`76282ba`, engine of session 11): 4549 PASS, 3792 FAIL, 161 HANG, 21 CRASH, 625 SKIP, 4265 not run.
**containerd** 2.0.7 and 2.4.3 on GitHub: `scripts/containerd-test.sh` passes (`3dca77f`, `787b153`).

## HANDOFF §11 as it was after session 12 (branches before the merges)

Each track is one local branch `s12-NAME`, **not pushed** (only an earlier state of two is: `wip/containerd`, `wip/gvisor`).
The worktrees `.claude/worktrees/agent-*` belong to them. Full reports, word for word: `docs/research/session-12-reports.md`,
read the part of a branch before you merge it. **No LTP test ran on any of them.** They claim 142 of the 392 failing tests.
Every branch merges into `s12` without a conflict; they conflict with each other as listed.

**Order for merging:** containerd, mqueue, sockets, procs, files, pipes, memory. Not yet: rewriter, gvisor.

| Branch | State | Before merging |
|---|---|---|
| `s12-containerd` | done locally, real containerd unknown | read its CI result; trigger `branches-ignore`; keep the pin tokio `=1.54.1` |
| `s12-mqueue` | mqueue and AIO done, own fixtures pass | clippy, `cargo test`, `stress.sh 40 mqueue` and `aio` |
| `s12-sockets` | sleeps and sockets done, rest not started | fmt, clippy, `cargo test`, bridge networks, sleep accuracy on an idle machine |
| `s12-procs` | zombies, orphans, signals done; credentials, scheduling, prctl not started | clippy, `cargo test`; put `procctl.rs` `Attrs` into `fork.rs` encode/decode |
| `s12-files` | many fixes, two fixtures fail | **`unix` hangs in `poll_while_receiving`** (cause unknown, not compared with `s12`); rebuild fixtures and rerun `fileops` (line 289) |
| `s12-pipes` | pipes and FIFOs done, ptys written but untested, inotify and stdin not started | fixtures `pty`, `epoll`, `splice`, `inotify`, `unix`; `stress.sh`; `dd bs=1k` on a quiet machine (first runs were slower) |
| `s12-memory` | core written, **fixture `mapping` fails at line 188** | find that cause; mprotect/mlock/mincore/advice checks; speed of fork; elixir and dotnet images |
| `s12-rewriter` | only D3, never run; unit test does not compile | see below; do not merge |
| `s12-gvisor` | workflow and script, no result seen | read its CI result; fill `tests/conformance/gvisor.txt` |

Conflicts between branches (files of engine-syscalls): mqueue with procs (`sigbox.rs`, `lib.rs`), pipes (`sys.rs`, `waiter.rs`),
files and memory (`sys.rs`); sockets with pipes (`waiter.rs`, `pty.rs`) and procs (`lib.rs`); pipes with files (`splice.rs`, `sys.rs`,
`vfs.rs`) and procs (`fork.rs`, `proctab.rs`); memory with files and rewriter (`sys.rs`); most touch `scripts/init.ps1`.
Two branches set the "sleeping" state in `/proc/PID/stat` (procs and pipes) and two add a lowest-free-fd hint to `FdTable`
(files: `low`, pipes: `full`): keep one of each.

**Approaches and findings, per branch**

- **mqueue** (`mqueue.rs`, `aio.rs`). A directory section per container and a section + mutex per queue; waiting through the futex
  table, no polling; `mq_notify` with signal, none and thread (tested with glibc). AIO runs the operation at `io_submit`; the
  context is a guest page with Linux's ring, so libaio can read events without a call. Found: `rt_sigtimedwait` lost `si_value`; a
  blocking netlink `recv` gave EAGAIN; the AIO ring took more events than it holds; `io_destroy` did not wait for running
  operations. Limits: no `read()` on a queue, no `/dev/mqueue`. New fd tag 16 in `fork.rs`.
- **sockets** (`sockopt.rs`, `waiter.rs`). Sleeps: 0.5 ms Windows tick, timer 0.7 ms early, the rest spun; a finer tick alone still
  overshot by 0.6 ms. Overshoot before 280 to 690 us, after 9 to 25 us in quiet moments under load; idle not measured, and the
  CPU cost of the spin is not measured. Found: connect to 0.0.0.0 must become loopback (EADDRNOTAVAIL before); options were
  ignored and lost on fork; accept on a socket that does not listen hung; MSG_MORE and TCP_CORK ignored; AF_UNIX autobind
  missing. SO_REUSEPORT is given to Winsock only after a probe, so that a container cannot take a port of the host.
  Not started: futex group, clock and timer errors (`clock_getres(-1)`), SysV corner cases, `/proc/PID/ns`, SIGIO.
- **procs** (`proctab.rs`, `sigsend.rs`, `procctl.rs`). The process table keeps zombies with their status; orphans go to the nearest
  subreaper or init, which hears it through its mailbox. `kill` had no permission check, `si_uid` was always 0, the core bit was
  never set, `rt_sigqueueinfo` was missing: fixed. Known, not fixed: `CLONE_VM|CLONE_VFORK` runs as fork (clone05);
  PARENT_SETTID is written after the snapshot (clone08); priorities, `sched_*`, ioprio, `setfsuid` are stubs; the `setreuid`
  rules are wrong; Windows counts CPU time in steps of 15.6 ms. The slot layout changed: old and new builds must not share a
  container. `sigerrs` may fail on real Linux if the host pipes core files.
- **files** (`files.rs`). `fstat`/`fchmod`/`fchown` used the inode as it was at open: now the current one. A guest could panic the
  engine with `writev` (sum of lengths overflowed). Also argument checks for pread/splice/dup3/close_range, `preadv2`, punch
  hole, F_GETLK merging, sysfs, ustat, O_PATH. Known, not fixed: mknod of devices gives EPERM, xattr removal, rename EXCHANGE,
  openat2, name_to_handle_at, leases and F_SETSIG. Always close fds with `FdTable::take`.
- **pipes** (`ring.rs`). Guest pipes and FIFOs are a 1 MiB section with a mutex and two events instead of Windows pipes; whether
  a reader or writer is left is a named object that each open end holds, so Windows counts it through fork and kill. Round trip
  22 to 25 us (23 to 30 before); 64 KiB blocks as fast as before; 1 KiB blocks unclear. **F97** is fixed here. Known, not
  fixed: eventfd is copied on fork (`eventfd.rs` is a draft); the epoll checks for loops, depth and size; EPOLLET rearm after a
  read; EPOLLRDHUP after our own shutdown; inotify IN_ACCESS and wrong IN_ISDIR; `read_std` has the race of F94.
- **memory** (`mem/`, `section.rs`, `memory.rs`). Placeholders work (S1, S2): any 4 KiB range can be cut out and replaced by a view;
  no VirtualAlloc/VirtualFree call may cross a cut. An executable view costs 10 to 40 ms against 80 us, so execute rights are
  asked for only with PROT_EXEC. Open: after `ftruncate` a child's write past the end gives no SIGBUS (suspect: the view of a
  file that is shorter than its mapping can grow, `section.rs` `View::map`). Not started: shmat address and nattch (D7), memfd
  seals (C10), membarrier, VmLck, dispatch of mseal; the plans for them are in the report.
- **rewriter** (`elf::functions`, `plan::analyse`). Decodes from known function starts (`.eh_frame_hdr`, symbols, pclntab, relocations)
  and follows the code. **Dangerous as it is:** a `0F 05` that is neither reached nor recognised stays unpatched and would enter the
  NT kernel. Idea: keep its page non-executable and look at it on the execute fault, which is also the design for self-modifying
  code (RWX pages are writable or executable on the host, never both). Suspected in today's code: a patch window that ends in a
  `call` puts the return address into the stub (C++ unwinding, Go stack scans), and `call fs:[..]` runs with a wrong scratch register.
- **containerd** (`crates/containerd-shim`, `docs/S5-containerd.md`). One shim per container that runs `winlinux run --keep`; TTRPC and
  protobuf by hand, because the crate `containerd-shim` does not build here (raw-dylib) and tonic needs `protoc`. The snapshotter is
  also the differ, since our layers are not directories; its store is separate from that of the CLI. Works with a test program that
  plays containerd (6 of 6 runs). Likely mistakes in `scripts/containerd-test.sh`: `nothing-left` expects no snapshots while the
  image exists, `delete-code` and `delete-killed` do not wait after `kill`. **F98** was found here.
- **gvisor** (`scripts/gvisor.sh`, `.github/workflows/gvisor.yml`). One result per test case, not per program; when a program crashes or
  hangs, its other cases still run. The agent was stopped before it reported.

**Done by the lead on `s12`:** LTP split over 10 runners with a cached reference and the failure texts as annotations (36 to
12 minutes), `scripts/ci-results.sh`, the pinned list, and F96 (signal frame).

## Session 13, second part (2026-12-23): sandbox hole, Docker commands, agents' second round

* **F104 (security)** Every container's token held the logon session's SID, because `\Sessions\N\BaseNamedObjects` lets only that SID
  create objects. The same SID is in the default DACL of nearly every program the user starts (`0x121411`), which includes
  PROCESS_TERMINATE, and the directory has an inheritable full grant for it: guest code could end the user's programs and read
  their named sections. PROCESS_VM_READ was denied by the integrity level only. Found because `supervise::tests::confined` failed when started
  from PowerShell (60 of 60); from Git Bash it passes, as processes there get another DACL. **Run that test from PowerShell.**
* **D137** So the SID is gone and our named mutexes, events and sections live in a private namespace (`engine-vfs/src/named.rs`): boundary
  "winlinux" + the user's SID, containers may only traverse it and create objects (0x6). `kernelbase` opens the session's directory
  before it looks at any name, so its functions fail in the sandbox for every named object; `named` has stand-ins for six of them that call
  `Nt*` directly. Names keep the prefix `Local\`, which is cut off. Jobs stay in `Local\`: only outsiders open them. Tried
  and dropped: a subdirectory of the session's directory (same failure), S-1-5-12 RESTRICTED in place of the SID (opens the user's registry).
  Objects made without security attributes are now private to the container; in the old directory they inherited a grant for the session.
* **D138** (docker-api) Dockerfile syntax known from BuildKit without BuildKit: here-documents (a RUN that is only `<<EOF` runs the text as a
  script), `ADD` of URLs with `--checksum`, `RUN --mount`: cache = a volume `buildcache-<hash of id>`, bind = a layer *below* the container's so
  that it is not in the result, tmpfs. `[a-z]` wildcards. Also `docker export`, `import`, `push`, `diff`. Push packs every layer
  anew (gzip), as `docker save` does, and asks the registry first; the login goes only to the registry's own host.
* **F105** `serves_only_its_pipe_by_default` failed in the gate although it passed before: it needs `target/debug/winlinux.exe`, which
  `cargo test` does not build, so it fails in every fresh worktree. First guess, wrong: load. It gets another existing file now.
* **F106** (B4) Only 1 syscall site each of 504 in musl and 423 in glibc is left to the exception path, none in node and libpython:
  longer patch windows are not worth it. Go binaries were not measured.
* **F107** `accept` said EAGAIN right after a `connect` that had returned (AF_UNIX, 259 gVisor cases). Fixed by agent A, with credentials,
  options and timeouts; `/proc/PID` of other processes had only six files (no exe, cwd, root, environ, limits, mounts, task).
* **D139** (B1) fork: runs of memory from 256 KiB on no longer go through the snapshot pipe. The child gets a handle to read its parent
  and copies them with up to 4 threads while the parent waits; zero pages are found by `memcmp`. Python's fork + exit + wait, median of
  8, on a loaded machine: 0 MB 38 -> 28 ms, 100 MB 195 -> 50 ms, 300 MB 470 -> 124 ms. What is left in a small fork: mounting the container in the
  child (7 to 20 ms, hidden by the spare when forks are not back to back) and about 13 ms for the snapshot itself.
* Pipes, old against new (agent B): 1 KiB blocks 150/214/180 vs 182/196/172 MB/s, 64 KiB 2.2/2.3/2.0 vs 2.6/3.7/2.6 GB/s, round trip
  24 to 31 vs 17 to 25 us. The exact sleep (700 us of spinning) costs 0.40 to 0.45 of a core for a loop of 1 ms sleeps: kept.
* Agent A: PARENT_SETTID with CLONE_VM is written before the copy; `dumpable` is inherited by fork; fixtures that fork do not belong in
  `run_fixtures.rs`; `sleeps` needs a quiet machine.
* Agent B: memfd seals are a section that every open file of the memfd holds; eventfd counters are shared after fork; EPOLLET rearms on
  writes, not on a partial read; `utimensat` stores atime. Known, not fixed: fchmod/fchown of an unlinked open file gives ENOENT;
  F_SEAL_WRITE's EBUSY sees only mappings of the caller; with an inotify watch every read and write walks two paths.
* Real Linux: all fixtures pass at `8cc7387` (the first merge of both agents).

## Session 13, third part (2026-12-23)

* **D140** (docker-api, `buildkit.rs`) Plain `docker build`, `docker compose build` and buildx with the docker driver work without
  `DOCKER_BUILDKIT=0`. Not BuildKit: its gRPC services around our own builder. `POST /session` (upgrade to h2c): we are the gRPC client and
  fetch files (`FileSync/DiffCopy`, fsutil packets), stdin contexts (`Upload/Pull`), secrets and passwords from the docker CLI.
  `POST /grpc`: we are the server; buildx calls `Control/Solve` (waits), `Control/Status` (stream) and, beside them, `LLBBridge/Ping`, `Solve`,
  `Return` with the build id in the metadata. `Build` connects them; whoever comes first waits up to 10 s for the other.
  buildx first makes an *internal* build without any `Solve` only to read our capabilities: an empty result is not an error.
  The message layouts were read from the descriptors inside the `docker-buildx` binary of the image `docker:cli` (0.39.1).
  The builder's progress is typed now (`build::Say`), `build::make(Job)` is the one entry for both protocols.
* **D141** (`layer.rs`) Files up to 1 MiB of a layer or build context are hashed while the tar is read and written by 6 threads; `extract_tar` returns the
  first error of a writer. Loading a context of 5000 small files + 50 MB: 11.7 -> 5.7 s (what is left is the client in its container reading its
  files). First guess was wrong: asking for files ahead of time alone changed nothing, the time was in creating files. Pulls use the same code (not measured).
* **F108** `CreatePrivateNamespaceW`/`OpenPrivateNamespaceW` works once per process: two threads that open it at the same moment make the second
  fail with ERROR_DUP_NAME. Seen as random unit test failures (`an_address_has_one_owner`, `slots_wake_and_are_reused`). `named::directory()` now holds a
  lock while it opens (`c7300f4`).
* **F109** The `sleeps` fixture failed twice (`late: poll`, `late: epoll_wait`) while the machine was at 100 % CPU, and passed 16 of 16
  times afterwards. Time-measuring fixtures need a machine without other builds.
  The same with `epoll` ("idle costs 62.5ms"): the waiter looks every 500 ms and Windows bills whole ticks of 15.6 ms, so 4 ticks are possible; 48
  runs under load gave 1 tick 42 times, 2 five times, 3 once, and the build of `787b153` costs the same. The limit is 100 ms now. More than 8 of these fixtures at
  once run out of Windows' 16384 dynamic ports (ENOBUFS).
* Agent B, round 3: pty (TCGETS2 family, packet mode, SIGTTIN/SIGTTOU, IUTF8); unlinked files keep their inode until the last close, also across
  processes (an exclusive open of the data file tells whether somebody holds it); openat2 with all RESOLVE flags inside `Overlay::resolve_as`; inotify cost of
  20 000 writes 3.0 -> 0.2 s; errnos of `.` and `..`, and `open("file/.")` no longer succeeds. Limits: the record and data of an unlinked file whose
  holder was killed, or that is only mmapped, stay until the container is removed; openat2 treats every `/proc` and `/dev` link as magic;
  BOTHER speeds read as 38400; no TCOOFF, ONOCR. Open: `/proc/self/fd/N` of an ordinary file shares the position (Linux opens it anew); a forked child's
  exit sends IN_CLOSE_* for inherited descriptors.
* Agent A, round 3: unix shutdown, RDHUP/HUP, ECONNRESET; descriptors in unread SCM_RIGHTS messages are closed with the receiver; one accept queue per
  listening name (prefork servers); clock errnos, SIGIO; `sched_*`, priority, ioprio; `vfork` waits for the child. Open: `/proc/PID/fd` and `maps` of others; shared datagram
  servers after fork; `shutdown` of a shared listener acts only in the calling process; own `SHUT_RD` can miss a `recv` just starting, a blocked send
  is not woken by the peer's `SHUT_RD`; TIOCOUTQ; SIGIO without `si_fd`; sched values are per process; clocks of other processes EINVAL.
* **F110** musl refuses robust mutexes (`pthread_mutexattr_setrobust` gives ENOSYS) when `get_robust_list` is missing: they never worked on Alpine. Now
  `sys::robust_exit` walks a thread's list when it ends (Linux: exit_robust_list), for all threads when the process ends. Not after SIGKILL: that is
  TerminateProcess, nothing runs in the victim any more; its robust locks still hang the waiters. A process with one thread ends through
  `Process::ending`, not `exit_now`: cleanup for every exit belongs into `ending`.
* Round of `67cd97f` (pushed by the user): LTP 812 of 967 (was 598), nothing lost; gVisor 7200 cases pass (was 4549), 94 that passed before do not (HANDOFF §11).
* **F111** Order of a deletion on real Linux (since 5.17 the name is dropped before the parent hears of it): IN_ATTRIB, IN_DELETE_SELF, IN_IGNORED of the file, then
  IN_DELETE of the parent. Our code and our fixture had IN_DELETE before IN_DELETE_SELF. The only fixture that failed on real Linux; it stops at the first
  difference, so what `inotify` checks after it had not been compared yet at that point.
* **F112** Open. In the gVisor round one `winlinux run` of thousands ended at once with "The process cannot access the file because it is being used by another process.
  (os error 32)" (51 lost cases, 196 in all: one binary). Not reproduced here: 240 starts six at once, 48 starts four at once on new stores. The error had no context;
  the start path now names the step. Look for "winlinux:" in the next gVisor results.
* End of session 13: `main` fast-forwarded to `s12` at the user's request (90 commits); only `s12-rewriter` (= `worktree-agent-a45671c82132dfac9`) stays out.
* `scripts/ci-results.sh` takes the check suite: LTP and gVisor runs of one commit have jobs of the same name and overwrote each other's files.

## Session 14 (2026-12-23), branch `s14`

* Work from the failures of the second gVisor round and of LTP: `/proc` of a process (`procself.rs`), exec checks that were too strict, credentials
  (`setfsuid`, securebits, ambient set), device nodes, `clock_*`, SysV limits, real-time signals that queue, handlers that start with a clean FPU,
  timers on CPU clocks and for one thread, SIGIO with `si_fd`, FIOSETOWN, mempolicy. New fixture `conform`; one part alone with `-e ONLY=name`.
* **D142** ptrace (`ptrace.rs`): the engine is the kernel of both sides, so Windows' debug API is not used. A traced thread puts its registers, siginfo and
  XSAVE area into a named section and sleeps; the tracer changes them there and sets an event. Attach, interrupt and "I am traced" go through the mailboxes
  of the processes (`sigbox.rs`). Stops: entry and end of a system call, a signal before its delivery, clone/exec/exit events, group stops, PTRACE_INTERRUPT.
  Memory with Read/WriteProcessMemory. Single step: the trap flag; the VEH goes on by itself inside our stubs, so a step ends in guest code. A system call that
  was interrupted shows its end with ERESTARTSYS and then its entry again, as on Linux. Checked with real programs: `strace -f`, `strace -p`,
  gdb with breakpoints, `next`, `step`, threads, `gdb -p`.
* **D143** (`procask.rs`) `/proc/PID/{maps,smaps,auxv,fd,fdinfo,task}` of another process: its mailbox listener is asked and answers into a section of the one who asks.
  gdb needs `auxv` to find out where a program was loaded. Thread ids now come from one counter per container, and are never a multiple of 4, as process ids always are.
* **F113** AF_UNIX lost data: of 16 MiB sent, 6.2 MB arrived when the writer closed early. Fixed in `4d5b236` (agent B).
* **F114** On Windows, peeking at a UDP socket does not remove a stored ICMP error: a loop that peeks until there is data never ends. `Sock::sift` takes it out with a real read;
  if two threads poll one socket at that moment, one datagram can be lost.
* Agent A (INET): option limits, addresses of the wrong family, big writes, TIME_WAIT and shutdown states, TCP_INFO; UDP errors of the peer, disconnect, control messages,
  FIONREAD, SIOCGSTAMP, multicast per interface. A socket bound to a group address is bound to all addresses on Windows: it also gets unicast to its port,
  which is wider than on Linux. Speed unchanged within the noise (Redis SET 26.9k/s, GET 28.3k/s).
* Agent B (AF_UNIX): truncated datagrams, SO_RCVTIMEO with MSG_WAITALL, descriptors that a plain `read()` drops are closed, a socket file has a mode and connect needs write
  permission on it. Round trip 18.5 to 22.1 us (before 20.1 to 26.7). Left: unconnected datagram sockets are always writable; descriptors in unread datagrams are not closed;
  a mode set with fchmod on a socket is lost in a fork child.
* The gate step `s5-cli-volume-postgres` failed once while two agents and a build were running: its 30 s for `initdb` were not enough (127 s in all). Run the gate on a quiet machine.

## Session 14, second part (2026-12-23), branch `s14-ptrace`, merged into `s14`

* **D144** B4 solved for Go (`engine-vfs/src/faults.rs`, `cpu.rs` `winlinux_debug_entry`). Windows writes 2 to 5 KiB below RSP for each exception, on goroutine stacks into
  the neighbour's. So the supervisor becomes the debugger of a process that runs a Go program (`elf::is_go`, the note of its linker): it gets the fault before anything is
  written, puts record and context into the `ThreadCtx` and sets the thread to our entry on the host stack. Only Go programs: the debugger costs one round trip per fault.
  It stays after exec (gosu -> java), so that path serves every kind of program. The guest is entered through a fixed TLS slot (`RESUME_SLOT`); nothing is written to its stack.
  2000 recovered nil panics: 0 bad in 60 runs.
* **F115** Never resume with `NtContinue` and a context without CONTEXT_FLOATING_POINT: the kernel then loads xmm0 to xmm5 from an old trap frame. The first version of D144 did; Go
  tests passed, but Cassandra's JVM (started by gosu) crashed in 8 of 13 starts. How it was found, because the first five guesses were wrong (upper YMM halves, red zone, page switching
  races): the wrong bytes in the crash reports were registers, two of them pointers 15 bytes apart = the slice our own handler gives to the decoder; then a check in the
  engine that compared the registers at the fault with those saved showed `ContextFlags` 0x100003. `gostack` now checks xmm0 to xmm7; before it looked at xmm7 only.
* **D145** Self-modifying and JIT code without a translator (`engine-cpu/src/mem/jit.rs`, S6-01). A private page that is writable and executable for the guest is one of the two on the
  host: a write makes it RW, running it makes it RX after a search for `syscall`. A site becomes `ud2` (VEH) and gets its bytes back before the next write. Only sites are
  changed that can be reached from RIP within the page, or directly behind `mov eax, imm32` below 512: a linear search changed HotSpot's relocation tables. Pages that
  only become executable (mprotect) are searched when they hold `0F 05`. After 512 switches a page stays both (shortcut in the code). Java, Node and .NET start as fast as before; PCRE2-JIT costs 14 us more
  for each compiled pattern. A translator would only be needed for code that builds a `syscall` in a page that changes all the time.
* **D146** linux/arm64 (S6-02, `engine-cpu/src/a64/`, `engine-syscalls/src/arm64.rs`, `signal/a64.rs`): our own interpreter for A64 with decoded blocks, about 180 million instructions/s at best.
  Not a separate crate, because `ThreadCtx`, `CpuBackend` and the VEH are in engine-cpu. Loads and stores are single asm instructions with a marker behind them; the VEH turns a fault there into a
  guest SIGSEGV. System call numbers are translated by name. Images are stored as `name:tag#arm64`. Runs: alpine (apk add), python:3.12-alpine (same output as x86 for a mixed workload), debian bookworm
  (bash, perl, apt), a static Go program. Missing: ptrace, AES/SHA/PMULL 64 (not announced), FP16, dot product, `--platform` in builds and the containerd shim (docker run and pull have it), exec of the other architecture (ENOEXEC).
  Never compared with a real arm64 kernel: `.github/workflows/arm64-reference.yml` does that after a push. One `inet` run left an empty log once, 30 reruns passed.
* **D147** File metadata (`gate.rs`, `layer.rs`): each layer has a cache of inodes and names, valid while a counter that all processes of the container share has not moved. A writer makes it odd before the commit
  and even after it; an odd count under the lock means a killed writer. The database of a container without `--keep` is no longer written through to the disk (a volume's is). A new file is opened once: `create_to_open`
  keeps the handle for `open_data`; a handle kept after a plain `create` made unlink take the file for one in use. stat 0.14-0.25 ms -> 4-9 us; `cp -r` of 1261 files 8.9 -> 4.4 s, `tar x` 11.5 -> 5.1 s,
  walk of /usr 569 -> 50 ms. What is left is NTFS and the virus scanner: about 1.5 ms per file that is created or opened.
* **D148** vfork without a copy of the stack (`Loan`): what the child writes to the parent's stack goes back; atimes are kept in memory and stored at exit; `/proc/PID/pagemap`.
* Plans of programs with 256 to 512 MB of code are cached (ClickHouse: exec 4.9 -> 1.7 s). Stubs of a program that execs itself found no room, because `map_near` kept away from the heap of the program before.
* ClickHouse compares the hash of its code in memory with the file and accepts a debugger as the reason for a difference: PTRACE_TRACEME of a process with several threads is EPERM. Programs that check their own code without
  such a way out cannot work here (they see our patches).
* `utime` was missing. EPERM, not ENOSYS, for the calls Docker's seccomp profile blocks (as real Docker). A netlink request with bytes behind it is accepted (iproute2 6).
* Agent C (files): O_TMPFILE, partial transfers at bad buffers, relatime, set-id and capability clearing on write, splice/tee without loss, F_SETLEASE (never broken; sees only the opens of its own process), order of rename's errnos,
  hard links to files of lower layers (images loaded before must be loaded again), inotify fdinfo and overflow. Left: statx btime = mtime, st_blocks ignores holes, xattr errno in /dev, IN_EXCL_UNLINK, readv stops at 16 MiB, F_SETOWN of a
  process that does not exist gives 0. Expects LTP fcntl23-27, 32, inotify05, 12, open14, openat03 to pass and fcntl33 to fail.
* Network agent, from the tests of Go's `net`: connect() whose peer has accepted and closed is a success; a lost EPOLLOUT on unix stream sockets (hung any edge-triggered writer); splice from a socket takes only what was written; prlimit64 of other
  processes; MSG_CMSG_CLOEXEC in msg_flags; /proc/net/igmp, igmp6. Go's net/netip, net/rpc, net/smtp, net/textproto, internal/poll and syscall pass completely. `net`: left are three tests that need NET_ADMIN, TestLookupCNAME (DNS answer differs),
  and TestTCPSpuriousConnSetupCompletion, which passes alone in 171 s (probably Windows' 16384 dynamic ports in TIME_WAIT, not proven). On the bridge network: no IPv6, and the `inet` fixture fails in `left_names` (old).
  A non-blocking connect to a unix listener under load once gave EAGAIN (`open_server` waits 20 ms for a free pipe instance).
* Images new in `scripts/sweep.sh`: consul, etcd, mosquitto, gitea, ghost, kafka, cassandra, clickhouse, valkey, nginx, jenkins, dart, varnish, meilisearch, qdrant, loki, fluent-bit, telegraf, s6 nginx, drupal, nextcloud, neo4j, cockroach, n8n, numpy. All pass (66 of 66 images in all)
; nextcloud needs 260 s, its start copies 30 000 files. MinIO cannot be pulled any more without a login.
* Agent for Go's and CPython's own tests. **mmap hints below the arena were ignored**, so later mappings filled a hole that the program then replaced with MAP_FIXED: heap corruption in Go's `runtime` tests (3 of 3 runs, now 0 of 3). A free
  hint is honoured anywhere (outside the arena at most 256 reservations, they are never released). CPU timers count cycles, not 15.6 ms ticks: a 3 s spin gives 306 SIGPROF, before 416. An exec'd program kept its parent's signal
  stack; an open FIFO knows its inode; an EPOLLET edge reports all that is ready; a unix listener handed to a child goes on accepting; `int3` in Go programs.
  Go 1.23 with `-short`: runtime, os, io, sync, time, encoding, net/http, crypto, testing all pass; without: all of runtime, os, time, sync, path/filepath, but `TestCPUProfileMultithreadMagnitude/parallel` in runtime/pprof fails (profile 47 to 74 % short; guess: SIGPROF
  coalesces when several periods pass while all processors are busy).
  CPython 3.12 on Alpine, about 45 modules: all pass but `test_fcntl_64_bit` (F_NOTIFY), test_socket (UDPLITE missing: 224 errors; not run again after the network fixes), two of test_ssl (Winsock drops data that is still queued when a reset comes), `test_stack_overflow` of
  faulthandler (Windows cannot write its exception record on a full stack, so the handler on the other stack never runs), and three that also fail on real Alpine (musl, patched ctypes; the agent's judgement). multiprocessing: `test_misc` and `test_processes` ran into 200 s per file.

### Session 14, third part: small files, arm64 crypto and speed, stack overflows

**D149** Small files are in the layer's database (`engine-vfs/src/body.rs`). Each NTFS file that is created or opened costs 1 to 1.5 ms (virus scanner), a commit 0.3 ms, a read of the database 40 us.
- *Image layers* have a table `small` with a second copy of each file up to 16 KiB beside its blob. Layers of older versions get it at the first `run` of the image (`upgrade`, `add_small`, into a copy of the database that is renamed over the old one, because
  running containers have that open); the image record then says `"small": true`. n8n took 190 s once on a busy machine, python 5 s.
- *New files* have their bytes in the inode record (`Data::Inline`, until now only for symlinks and links to lower layers) until they are larger than 16 KiB, one open file wrote for the third time (a commit per write is slower than a write to a file), or somebody needs a handle
  (shared mapping, memfd): `Layer::spill` writes the file and changes the record to `Data::Upper` in one transaction. There is no way back. `Body` hides all this: `file()`, `small()`, `write_at()`, `resize()`.
- An unlink must know that a small file is open, without a file handle to look for: each `Body` holds a named event (`Gate::hold`), handed on in fork and SCM_RIGHTS.
- Layers with a size limit (tmpfs size=, `--storage-opt`) keep all files on disk: `Quota::measure` counts them there. `Overlay::create` (used by tests and set-up) also makes a file at once, only `create_to_open` does not.
- A process keeps its metadata cache over its own commits (`Writer::changed`); before, each commit made the next path lookup go to the database (rsync: 6 commits a file).
- Quiet machine, before and after: create 1474 -> 311 us, open+write of a small file 286 (create+write in one was 1867), `cp -r` 4300 -> 1300 a file, first read of an image's file 1089 -> 231, next ones 33, unlink 1419 -> 285, python with asyncio, http.server and sqlite3 1.0 s (under load 1.95 -> 1.42 s).
**F116** A file that is replaced by rename while another process opens it gave ENOENT or EACCES (lookup and open are two steps, and the unlink opens the file alone for a moment). `openat` looks the name up again (`REPLACED`). The `fsem` fixture counts: 131 of 240 opens failed on the old build.
**D150** Every process with a SIGSEGV or SIGBUS handler with SA_ONSTACK is watched by the supervisor as debugger (`watch_faults`, was: only Go), so that handlers run after a stack overflow; also with a MAP_GROWSDOWN mapping. That includes all Rust programs: 4 ms at start, 40 to 50 us a thread.
  Single steps stay with the in-process handler (ptrace hung otherwise). cdb cannot attach to a watched process.
**F117** Windows suspends a thread that waits for a processor only when it runs again: 11 ms for whoever sends it a signal, so timers of busy programs were far too slow (12 % of the SIGPROF, now 97 to 99 %). `cpu::interrupt` raises its priority first and always sets it back to normal
  (what it read could come from another `interrupt` at the same time).
* arm64 (agent): AES, SHA-1, SHA-256, PMULL, dot product in software, checked against FIPS 197, FIPS 180-4 and a GCM vector, and OpenSSL digests and ciphers against the amd64 container (not AES-GCM). Conditional branches do not end a block, CMP and B.cond are one step:
  a python workload 47.9 -> 32.9 s. Indirect calls are no faster. `docker build --platform linux/arm64`, classic and BuildKit, tested with the real CLI; TARGETARCH and `FROM --platform=` too.
* Syscalls (agent): MAP_GROWSDOWN, F_NOTIFY, membarrier GLOBAL (runs on each processor once), `*_STAT` with an id, FUTEX_CMP_REQUEUE between processes, kcmp EPERM as Docker's profile. LTP's kcmp01 to 03 skip only on ENOSYS, so they may now count as failures.
- `copy_up` of a small file puts the bytes into the record too, read from the image layer's table: first write to an image file 7.7 -> 0.96 ms (compared with a build without small files).
**F118** The gate failed once in `mqueue`: the parent was starved for more than 150 ms, so a message was there before its 30 ms alarm rang. No signal was lost (it came later). Both waits of the test are longer now. Git Bash itself can hang when it starts many processes on a loaded machine:
  use `.harness/tmp/hang.py` style drivers (Python, `subprocess`) to look for hangs, not a shell loop.
* The sweep's `fluentbit` failed once with a timeout: its limit of 40 s included the one-time copy of 23 198 small files of an image pulled before D149 (14 s on a quiet machine).
* State `d8bc8a9`: gate `-Stage 6` ALL GREEN (142 steps), sweep 66 of 66; nextcloud 260 -> 149 s, n8n 39 s. Nothing pushed: no LTP, gVisor or real-Linux run of session 14 yet.

### Session 14, fourth part (2026-12-24): large programs, commit on touch, arm64 JIT, credentials and seccomp

**D151** Large programs are shown from the image file, not copied (`Object::image`, `GuestMemory::map_image`, `Inner::own`, `elf.rs untouched()`). A blob of an image never changes, so for files of 16 MiB and more the runs of 128 KiB and more without a patch are
views of the file; the rest is copied. ClickHouse: 61 % of 276 MB of code in 190 such runs. Views of a PAGE_EXECUTE_WRITECOPY section, mapped PAGE_EXECUTE_READ, because Windows charges commit for a whole copy-on-write view at once. Who gets write access to such pages (mprotect)
gets them as private memory first (`own`); another thread that faults meanwhile tries again (`fault_in`). Large private mappings of image files that are not executable work the same way (`memory.rs map_file`).
- The patch plan of such a program is found by (blob hash, offset, length, entry points), so the code is not read to make a key. A container only names the blob; on a miss the supervisor reads it from the store itself, so nobody can plant a wrong plan (`broker::plan`, `plan::Part`).
- Patches are prepared from the file's bytes before anything is mapped (`rewrite::prepare`, then `Patches::apply`).
- PTRACE_POKE there needs VirtualProtectEx with PAGE_EXECUTE_WRITECOPY. shortcut: a child forked later sees the file's bytes again.
- Median start, before -> after: ClickHouse 1200 -> 966 ms (least 694), node 611 -> 428, grafana 837 -> 661, loki 350 -> 289, mongod 1293 -> 1189. Commit of a ClickHouse process 472 -> 208 MB. After a change of plan.rs or rewrite.rs the first start of each program is slow (all plans are made anew).
- `/proc/PID/maps` has offset, device, inode and path as Linux (`Vma::file`); programs were "[image]" before.
**D152** Private mappings of 128 MiB and more are only reserved until they are touched (`Inner::untouched`, `touch`, `commit_lazily`), then committed 4 MiB at a time by a fault of guest code (`fault_in`) or a system call that uses the memory (`check`). Windows counts committed memory against RAM + pagefile whether it is
used or not. So a program can map 8 TiB for writing (before: ENOMEM above the machine's limit), node 26 has 132 MB of commit instead of 639 (V8's 512 MB of RWX), and fork skips such ranges: a process with an empty 4 GiB mapping 1.7 s -> 20 ms.
Not for smaller ones: Windows writes the record of a fault below the stack pointer, so no stack may be such memory, nor Go's 64 MiB arenas with the goroutine stacks. Memory that is executable but not writable is committed at once, as it has to be searched.
shortcut: another process that reads such pages (process_vm_readv, /proc/PID/mem) gets an error, not zeros.
A touch for which there is no memory (`--memory`, or Windows' limit) ends the process with SIGKILL, exit 137, as Linux's OOM killer (`mem::STARVED`); mappings below 128 MiB still get ENOMEM from mmap. dockerd's `OOMKilled` stays false.
**D153** (agent) arm64: a baseline JIT to x86-64 for blocks that ran 50 times (`a64/jit.rs`, 32 MB of code per thread, `WINLINUX_NO_JIT=1` turns it off). x0-x3, x19, x20 and sp are in the same host registers in every block, so that links need no moves; everything without a form of its own calls the interpreter's
`exec`. A NOP behind each load and store carries the distance to its fault stub: no side table. Code is never writable and executable at once. Against the interpreter: integer 4.2x, memory 5.7x, calls 8.2x; Python loops 8.5x, json 9.2x, regex 8.1x. Checked by running 150 random cases of each operation both ways.
node 22 for arm64 (a JIT inside the JIT; all code is thrown away at each IC IVAU): 11.5 -> 9.4 s for a small script, so it does not lose, but gains little. Next: native `udiv`/`sdiv`, FP and SIMD (39 M helper calls in the Python run: FP 19 M, SIMD 11 M, division 7 M); drop only the pages that changed.
**D154** (agent) Processes and permissions:
- Credentials belong to the thread (`cred.rs`): one set, and entries of their own only for threads that differ.
- `--cap-add`, `--cap-drop`, `--privileged`, `--security-opt seccomp=unconfined`, also through dockerd. NET_RAW, SETFCAP and WAKE_ALARM are enforced as well.
- **Docker's default seccomp profile is on by default** (`seccomp::profile`, only the answers that differ): clone3 ENOSYS, unshare, mbind, pidfd_getfd without SYS_PTRACE EPERM ... Fixtures and conformance runs that need such calls use `seccomp=unconfined`, as the reference in CI does.
- SIGKILL goes through the mailbox of the process, so that it lets go of its robust futexes (F110 solved); TerminateProcess after 1 s. The same for PI futexes with a dead owner.
- A signal for the process goes to the main thread if that does not block it (`reserve_for_leader`), for about 20 ms, then to anybody.
- `/proc/PID/fd/N` of another process can be opened, and pidfd_getfd works (`procask::file`), with the ptrace access check.
- Left: robust locks stay held after a crash of the engine; `Seccomp:` in status says 0; root can list another user's /proc/PID/fd without SYS_PTRACE; custom seccomp profiles are refused by the CLI and ignored by dockerd.
**F119** `winlinux run -i IMAGE node - < file` ended in an assertion of libuv: stdin that is redirected from a file was a pipe for fstat, but EPERM for epoll_ctl, and a nonblocking read gave end of file. It is a pipe everywhere now, as Docker's (found with node for arm64, but it was the same on x86-64).
**F120** A test without an entrypoint: `--host-elf X node:22-alpine ARG` runs the image's entrypoint script; use `-v .../fixtures:/fx --entrypoint /fx/NAME` for fixtures that need another image's files.
* State `4dc2ea2`: gate `-Stage 6` ALL GREEN (147 steps), sweep 66 of 66, `stress.sh 10` on seven fixtures without a failure. Nothing pushed: no LTP, gVisor or real-Linux run of session 14 yet.

### Session 14, fifth part (2026-12-24): libraries shown from the image, cheap process starts

**D155** Code of shared libraries of 16 MiB and more is shown from the image as programs are (`elf::map_library`, used by `map_file`): rustc -V takes 43 MB of commit instead of 242 and starts in 286 instead of 395 ms. A lower limit gave nothing for python, java, perl: opening a file with execute rights
costs 10 ms and more (virus scanner). An access behind the end of a file, in a private mapping, is SIGBUS (`mem::BEYOND`, `memory::has_grown`); system calls get EFAULT there. shortcut: /proc/PID/maps shows that tail as a line of its own.
**D156** The supervisor keeps up to 4 fork children ready for the whole container (`engine-vfs/src/spares.rs`), as many as there were forks in the last second; after 5 s without a fork all but one are let go. Before, each process that forked made one spare for itself (D91; `WINLINUX_NO_SPARE` is gone),
so scripts that start many short processes hardly used any. A spare is chosen by its header and environment; the snapshot brings the standard handles of the parent. None are kept while the container is within 32 processes or 128 MB of its limits (`Launcher::has_room`): with `--pids-limit 5` the spares made forks fail.
**D157** Patched code of image files below 16 MiB is shared by the processes of a container (`engine-cpu/src/prepared.rs`): the first one puts code and stubs into a named section, the next ones map it. This works because the layout is the same each time; the key has the blob's hash, the range, the address and the entry
stub's address. The supervisor holds the sections (`broker::keep`), 256 MB at most, oldest go first; they are outside the container's memory limit. Read-only mappings of image files from 32 KiB on are views of the file, no copies. Programs from 32 KiB on are read through a mapping.
Before -> after, busy machine, kafka's image (busybox linked with libcrypto): `( : )` 32-44 -> 21, `/bin/true` 47-56 -> 37, `echo | grep` 100-133 -> 67-82, `exec` chain 63-71 -> 36-59 ms.
What is left of a `/bin/true`, before D157: exec 19-27 ms, the program's own start 25-35, the end of the Windows process 5.5-8 until the parent hears of it. Mounting takes the spare about 19 ms: 4 the upper database, 12.6 the layers. Next: tell the parent of the exit before Windows takes the process apart; open layers lazily.
**D158** x86-64 programs get a vDSO (`engine-cpu/src/vdso.rs`, one page made by hand: ELF header, tables, code): `clock_gettime`, `gettimeofday`, `time` cost 40 ns instead of 800 (any system call: 600 to 750). The code calls the engine's `vdso::clock` on the guest's stack; that is safe because `interrupt` retries
for a thread in host code. The address lies in the syscall entry page, so a fork child finds its own. When a tracer steps into it, the exception handler does the call itself. No `getcpu` (it has to respect the emulated affinity) and none for arm64. `--strace` no longer shows clock calls, as on Linux.

### Session 14, last part (2026-12-24): reconstructed in session 15 from the commits, as the machine was lost

* `28e99ff` (agent) arm64 JIT: native forms for division, FP, SIMD and exclusives; a change of code drops only the blocks it touches (D153's "next").
* `ef63c84` (agent) dockerd: `pause` freezes the job object (`job.rs`); `OOMKilled`, the `oom` event and `memory.events`; custom seccomp profiles, `no-new-privileges`, `exec --privileged`; the real `Seccomp:` in /proc/PID/status; `--shm-size`;
  `docker cp` without `tar` or `stat` in the image (`archive.rs`); log rotation and replay (`logfile.rs`). This closes three items of D154's "Left".
* `2bed4d8` vDSO (D158). HANDOFF §7 still called it "not started".
* `56a00f7` "all commits" (by the user, everything that lay in the directory): two unfinished pieces of work on fork and exec. `layer.rs`: opening a container's layer commits nothing when its root exists already (a commit waits for the disk).
  `spares.rs`: spares are counted per key, so that forks with one key do not make the supervisor start spares for another. Also scratch files, among them a copy of winlinux.exe (`.harness/sweep/wl2.exe`, removed again in session 15; still in the history).
* The last measurement (fork.sh, microseconds, before `56a00f7` -> with it, two rounds): `( : )` 26447 -> 24657, 27091 -> 23495; `/bin/true` 48786 -> 43935, 45967 -> 40479; `echo | grep` 75755 -> 75110, 81619 -> 75095; `exec` chain 51137 -> 51706, 47594 -> 50108.
  So about 10 % for a fork, nothing for the rest. The other benchmark of that day (`pgb.sh`, a database, rounds and milliseconds: OLD 106/22792 and 119/28793, NOW 137/33838, 136/33367, 130/30034) is lost; if it is rounds per time, it shows no gain (4.65 and 4.13 a second -> 4.05, 4.08, 4.33).

### Session 15 (2026-12-24, on a Linux machine): the virus scanner's finding

**F121** Sophos on the company's machine reported `.harness/tmp/b1/winlinux.exe` as "Creds_4a (T1003.001)", malicious behaviour, during the fork benchmark, stopped it, and the local repository was gone afterwards. T1003.001 is MITRE's "OS credential dumping: LSASS memory". What the rule looks at is not public,
so the cause is an inference, not a proof. winlinux never opened lsass, SAM or a credential store (`creds.rs` reads Docker's own `~/.docker/config.json` and calls the credential helper named there, for `pull`; nothing else). But it did ask for what such programs ask for:
- `rusage::mem_of` opened each process of the table with QUERY_LIMITED | VM_READ (0x1010, the mask that public detection rules for credential dumping name), at every `ps` and `/proc/PID/stat`, only to ask how much memory it has;
- every fork with 256 KiB of memory or more gave the child a VM_READ handle of its parent (D139), a vfork one with VM_WRITE and VM_OPERATION;
- process ids came from a shared table without a check who has that id now: Windows gives ids of ended processes to others, so in bad luck the process opened was somebody else's;
- `/proc/PID/mem`, `process_vm_readv/writev` and PTRACE_POKE used ReadProcessMemory and WriteProcessMemory; `scripts/stackscan.ps1` did so from PowerShell, for any process id;
- the supervisor is a debugger of its own container's processes (D150). This stays.
**D159** No process of ours opens another one's memory.
- Its owner is asked instead (`procask.rs`, questions READ, WRITE, POKE, GIVE_BACK): its listener thread copies through the section of the question, checks the guest's own protections, and cannot be made to touch anything but guest memory. A page of D152 that was never touched now reads as zeros. The section is used again, so a debugger that peeks thousands of words makes one.
- fork sends runs of 256 KiB and more through a section without a name of 64 MiB at most (`window.rs`), in rounds, each side with up to 4 threads; if there is no memory for it, through the pipe. This is a second copy.
- `engine_vfs::peer::open` is the only OpenProcess. It can only look, wait, end and copy handles, and the last two only for programs that are ours (by the name of their image, while a handle keeps the id from being used again). The test `nobody_else_opens_processes` reads the sources of all crates.
- `WINLINUX_NO_DEBUGGER=1` starts containers without the debugger, for machines where it is not allowed; Go programs that recover from nil pointers can then damage a stack, and no handler runs after a stack overflow.
- The `gate` workflow turns on Windows' audit of kernel objects before the tests and lists afterwards who opened lsass.exe.
- Nobody can promise that no scanner ever complains: the exe is not signed, loads foreign machine code and starts many processes. A signature and an exclusion by the machine's administrators are the honest way; do not try to look different to a scanner.
**F122** Linux writes through `/proc/PID/mem` to read-only pages as well, ours gave EIO. The new fixture `crossmem` checks this, partial transfers at holes, a stopped owner and forks of 200 MB.
* Without a Windows machine: `scripts/cross.sh` (mingw, Wine, Docker). Wine 9 has no private namespaces, so containers do not run there; 102 unit tests do (`tests/wine.txt`). The rest is the `gate` workflow: `init.ps1` now goes on after a failure with `GATE_KEEP_GOING=1`.
**F123** A listening AF_UNIX socket that a fork hands to the child was refused for a moment (`handed_on` in the unix fixture): the parent closed it before the child served it, and with the last handle the shared queue went away, which `connect` takes for the word that somebody listens. An old gap; fork returns
earlier since D159 and the gate hit it. The queue's section now travels with the socket.
**F124** 2^n for arm64's fixed-point conversions came from the C library (`powi` -> `pow`), which raises "inexact" on some processors and not on others: interpreter and JIT differed on a CI machine only. `fp::pow2` builds the number.
**F125** The order of checks in the kernel shows: `setns` looks at the descriptor and the kind of namespace, `clock_settime` and `settimeofday` at the time, before they ask for the right.
* LTP of `9519b1c`: 906, `3a56564`: 911 of 967. Agents' work of this session: renamed directories of the host (`moves.rs`), futexes shared by processes, start of signals and threads, O_ASYNC on pipes, timer overruns, kcmp, termio, remap_file_pages, protected_symlinks, exact CPU times (cycle counts), layers opened when needed,
  spares that share places, a double close of a standard handle.
* clock_gettime04 (5 ms) and epoll_pwait03 are limits of time that a shared runner with three containers breaks now and then.
* The two LTP tests that "hang" do not: `inotify09` is written to race for 150 s and `conformance.sh` ends every test at 60 s; `epoll01` forks once per combination, thousands of times, and a fork takes 25 ms here. Likewise fork14, fcntl14 and futex_cmp_requeue01 (1000 processes): only a faster fork helps [REMAINING 4].
**F126** Asking WMI for `Win32_Process` makes its service open every process with 0x10 and 0x1410 (read memory), lsass.exe included: 616 times in one gate, by our own watchdog. `init.ps1` did it too (`s4-orphan-kill`), on the machine where Sophos raised the alarm. winlinux itself never opened lsass.exe in any run.
Now nothing of ours asks WMI for processes, except the watchdog in CI, which reads performance counters.
**F127** SIGKILL was put into the mailbox before the killer opened the process. One that had ended itself by then gave ESRCH, so `ctr task kill -s KILL` of an exec session said "process already finished" of the process it had just killed. The handle is opened first now.
**F128** Windows Server (2025, CI) sends every datagram with a type of service of 0, set by option or by control message; Windows 11 sends what was asked for. `init.ps1` tells the inet fixture so on a server (`HOST_WITHOUT_TOS=1`); elsewhere the check stays strict.
* `restart_policy_health_stop_signal` stopped its containers a second after the start. Before the script has set its trap, pid 1 ignores the signal, as on Linux: the test was wrong, not the daemon. It waits for the script's word now.
* The `unix` fixture once took 85 s and once 56 s, else 7 to 9 s. On a quiet machine new and old exe take the same (6.7 to 7.4 s, five rounds each): it was the load, half of its time is `poll_while_receiving`, which has more busy threads than processors.
* Tried without gain, under Wine only: a smaller section with several places in `window.rs`, so that parent and child copy at the same time.
**F129** `docker pause` could stop every container with a layer of the same image, and dockerd's `changes`, until `unpause`: opening an image layer took redb's locks on the file (one of them blocking), and pause froze a process that had one. Found with stacks of all processes (`scripts/stacks.py`, cdb in CI): the frozen child of a fork stood in NtUnlockFile, dockerd in LockFileEx.
It was the reason why three neighbouring tests of dockerd failed in the gate and passed alone, before session 15 as well.
**D160** Image layers are opened without locks (`Unchanging` in layer.rs). Their files are made under another name and never written to again. Layers that somebody writes to keep the gate (F31), which pause waits for.
**F130** A thread that is interrupted while it is in a stub of the rewriter went back to its normal priority at once. Next to busy programs it may then not come to leave the stub for a while, and `kick` gives up after 50 attempts: the signal waits for the next system call. `interrupt` now lets it run on at the high priority, up to 50 times, before it says Retry.
Found through `interrupt_never_stops_inside_fs_stub`, which got 7 stops in 60 s next to six busy loops, and 77 to 174 with this. The rest was real too: a loop whose hot path has a stub is found at the stub's last jump in 99.96 % of the looks (measured: 445 of 1,044,703 were outside), so that only 1 interrupt in 40 succeeded. `out_of_stub` now does that jump for the thread.
**F131** A container that was killed while its writable layer was being made (its daemon killed, a power loss) never started again: "Not a redb database: magic number mismatch". redb writes the magic number last and refuses a file without it. Such a file (nine zeros at the start) is emptied and made again; other contents stay an error.
This was the last of the three dockerd tests that failed in the gate only: the test kills the daemon right after it has started five containers.
* `tasklist` asks WMI too (F126): a dockerd test used it.
**F132** `wait` could say ECHILD while another thread of the process (the one that reads its mailbox) was just taking an orphan: the row was no longer marked, and the child not yet in the table. `adopt` takes one at a time, and `wait` looks once more before it gives up. Found by reading; I first took it for the cause of F133, which it was not.
**F133** A thread that a traced thread makes (PTRACE_O_TRACECLONE) said only when it first ran that it is traced. Next to busy programs that takes longer than the 0.1 s the process of the ptrace fixture lives, and the tracer waited for a thread it had never heard of (ECHILD, 10 of 10 rounds beside six busy loops, 0 of 15 without). `spawn_thread` now says so before clone returns, as on Linux.
* Session 15, end: the gate is ALL GREEN at `b5e00d6`, 126 steps. Who opened lsass.exe in it: WmiPrvSE.exe, 2 times (6 before the dockerd test stopped calling `tasklist`), nobody of ours. What asks WMI for those 2 is not known: nothing of ours does, as far as a search of the scripts and tests shows.
* Fork with 300 MB, tried and dropped: windows of 64, 32 and 16 MB in two halves, the parent filling one while the child empties the other. 87 to 88 ms became 90, 85 and 82 to 83 (exe before D159: 49). The time is not in waiting for each other.

### Session 15, last part: the debugger without the right to read memory

**D161** The supervisor is still the debugger of processes with a SIGSEGV or SIGBUS handler on another stack (D150: all Rust and Go programs), but no longer opens them with PROCESS_VM_READ, WRITE and OPERATION. That was left over from D159, and just what a virus scanner looks for: one program that opens many others to read their memory.
What it knows of a fault goes into a section of its own making (`Board`, 32 places; the process gets the handle as the answer to "faults"); the thread is moved to `winlinux_debug_entry` with the place in rcx and finds its context through the TEB itself. `Board::native` = 0 stands for what the supervisor read from `in_guest`: compiled arm64 code is not the guest's, its faults go to our own handler.
A place belongs to a thread until it has read it: a signal (`interrupt`) can move the thread away before that. My first version forgot this, and after 32 such meetings faults went onto the guest's stack again; the fixture gostack found it after 300 to 1400 rounds.
The page probe in mem.rs (`readable`) uses `copy_guest`. None of our programs imports ReadProcessMemory or WriteProcessMemory any more; the gate looks for the names in the exes.
A fault of host code outside of every image (a trampoline that a virus scanner puts into ntdll, say) would now end the process at the `ud2` of the entry; before, it took its usual way. None was ever seen.
The debugger's thread runs at the highest priority: each thread that starts, ends or faults in a watched process waits for it. gostack beside six busy loops: over 60 s (exe before session 15, three times), 57 to over 60 s (D161), 57, 35 and 22 s (with the priority).

### Session 15: 149 real images in CI

The `sweep` workflow runs `scripts/sweep.sh` in Docker on Linux and here. At `40b7b2a` 148 pass there and 135 of those here. What the 13 were:
**F134** The rewriter changed data. A linear sweep of `.text` takes tables for code where they happen to decode as `fs:` or `syscall`: 48 places in each libcrypto of OpenSSL 3 (its P-256 table: kong's "ee key too small"), GHC's info tables (haskell, pandoc), and .NET's DLLs, which are PE files and are mapped executable: 146,000 places in PowerShell's image alone
(jellyfin "Bad method token", powershell, dotnet sdk, aspnet). Studied with 31 images, 9240 ELF files.
**D162** What lies in a function of the file's `.eh_frame` is code (`functions.rs`): nothing contradicted it in any file. FUNC symbols are no proof, GHC's span data. Elsewhere `judge.rs` wants evidence: ordinary instructions around the place, and one that loads the number of the call or the offset of the variable. It takes all 15,656 system calls of known functions.
PE files are not looked at. For a file from the store the supervisor reads the functions itself: a container must not decide what others get from the cache. `tests/corpus.rs` (ignored; needs unpacked images) checks that no system call is missed: 5 of 18,964 "missed", all of them data that looks like one.
**F135** etcd hung: it maps 10 GB of a file of 16 KB with MAP_POPULATE, and we touched every page behind the end, a fault each. Linux stops at the first page that is not there.
**F136** `winlinux run` made no directory for a `VOLUME` of the image that the image does not contain (uptime-kuma, syncthing); dockerd does. `chown user /dev/stdout` was EPERM (envoy); now it is accepted and forgotten, like fchown of a pipe before.
* Not known yet: scylla ("fork snapshot: failed to fill whole buffer", then 240 s of nothing) and unbound (answers without an address). Both tests now print their logs.
* gVisor, round 3: 11,090 cases pass (7200 before session 14). Small ones fixed with this: sizes of signal masks (ppoll, pselect6, epoll_pwait), PR_SET_MM, SO_LINGER on UDP, IP_MULTICAST_TTL and _LOOP on IPv6 sockets, -1 for the default, process_vm_readv with the number of a thread of our own.

### Session 15: the mistake of `7b0abb8`, ACLs, a new way of working

**F137** `7b0abb8` broke about 58 of the images and most LTP tests: SIGILL at `__restore_rt`, wherever glibc returned from a signal handler. glibc's `.eh_frame` entry of that function begins one byte early (old unwinders look up the address before the return address), and `functions.rs` (D162)
took it at its word: decoded from there, `syscall` is still found, but the window of the patch began inside `mov rax, 15`. 50 of 50 entries in the corpus are so; OCaml's signal frames (also marked `S`) begin where they say, so the bytes decide (`starts_early`). `corpus.rs` had only asked whether a system call is
missed, not where the patch begins; now it asks both, and reports 50 "torn" with the mistake put back. All 1,315,971 patches of files up to 60 MB begin where `objdump` sees an instruction.
**D163** POSIX ACLs (`engine-vfs/src/acl.rs`): `system.posix_acl_access` and `_default` are kept as xattrs in the inode record, minimal lists are folded into the mode, chmod changes the list, new files take the directory's default list in place of the umask (`Inode.umask`, never stored). Checked by unit tests under Wine only: not
compared with real Linux yet, and gVisor's 30 cases have not run since. Bind mounts of the host have none (EOPNOTSUPP, as for other xattrs).
**D164** Under Wine, and only with `WINLINUX_NO_SANDBOX=1`, `named.rs` uses a plain object directory in place of the private namespace, which Wine 9 does not have. For experiment E4 of `docs/FASTER.md`; it compiles, whether a container runs was not seen.
**D165** The user: little GitHub, never all images there. `sweep` runs only the tests that a commit message names, at most 20 (`scripts/sweep-names.sh`), and never on Linux; the results from there are in `tests/sweep-linux.tsv` (149 pass at `7b0abb8`, 148 at `40b7b2a`, where gradle's test was wrong). The output of the Linux runs was not kept by the workflow, and no
system calls were recorded. Fixture workflows start only when fixtures change. One full push had cost 114 minutes of runners.

### Session 15, end: recordings of Linux, and the last two images without a cause

**D166** Linux is recorded once: `record.sh`, `diverge.py` and `--strace` in a form that both sides share (`strace.rs`). What is compared is the *outcome* of a call (which error, or none) with all outcomes that the same call (name, paths, kind of file, option) had on Linux, over the whole run.
Comparing thread by thread was tried first: useless for Go and Java, whose work moves between threads. Condensed to outcomes, a recording is some KB (mysql with 436,000 calls: 360 KB). The trace names the first program itself: no call of a guest's starts it, and without that line no family of processes had a name.
**F138** scylla maps 32 TiB (PROT_NONE) to cut 16 aligned ones out of them; the arena has 16. What does not fit goes to 0x4000_0000_0000 and up, reserved when asked for. Then it ended because `/proc/sys/fs/aio-nr` was missing; with it nine other files that images open on Linux (`tests/kernel-files.txt`).
**F139** unbound refused dig: a UDP socket that was bound to 0.0.0.0:0 stays on Windows' wildcard, so that it can send inside and outside. What it sent to its own container came from 127.0.0.1, which stands for the *host* there (172.x.0.1), and unbound answers only 127.0.0.0/8. connect() now gives it a new
Windows socket on the container's address with the same port, sendto() names that address in IN_PKTINFO. The fixture `net`, which the gate also runs on a bridge, has both.
**F140** `7b0abb8` made fchmod and fchown of an open FIFO do nothing (FIFOs count as pipes there, and pipes keep no owner here). Found by the fixture `pipes`, in the first full gate after it.
**F141** engine-vfs did not compile alone: `named.rs` (D164) used a feature of windows-sys that only other crates asked for, so that builds of the whole workspace hid it, and dockerd's and the shim's tests failed in the gate. `cross.sh clippy` now checks each crate alone too.
* `s3-restart-fixture` failed once more (2297 ms, not 1000): in that round the parent's own sleep of 500 ms took 1500 ms as well, so the runner stood still. It passed in the next.

### Session 15, 2026-12-25: 48 more images

**D167** The guest's memory is above 0x4000_0000_0000, as on Linux, where only huge or fixed mappings are lower: arena at 0x6000_0000_0000 (16 TiB), shared window at 0x4100_0000_0000, huge ones from 0x1000_0000_0000.
Not 0x4000_0000_0000 itself (SQL Server's), not 0x55.. (Wine's loader; found because a unit test failed there).
**F142** SQL Server ends if /proc/self/maps shows anything below 0x4000_0000_0000 ("Invalid mapping of address"): it keeps its emulated Windows there.
**F143** SBCL maps its static space at 0x50000000 with MAP_32BIT and ends if it gets another place. We ignored a wish together with MAP_32BIT. Now `At::Low(wish)`. Fixture `mapping`.
**D168** On a bridge, 0.0.0.0, 127.0.0.1, ::1 and the container's address are all 127.B.C.D on Windows, so only one of them could have a port. `ports.rs` now keeps one entry per side (`Side`): who calls 127.0.0.1 looks for a socket there, then for one on all addresses; a second socket on another side gets another Windows port.
"Only for the container itself" follows from the side. getpeername says the address that was called (`bridge::called`). On the host's network Windows lets a socket have all addresses while another listens on one; `procfs::clashes` refuses that among sockets of one container, as Linux does (IPv4 next to `::` is not seen). Fixture `net`.
**F144** CrateDB, like many Java servers, listens on ::1, 127.0.0.1 and its own address; it took 4200, 4201 and 4202, and nobody found it at 4200.
**F145** jellyfin crashed in `MethodTable::IsEquivalentTo(x, NULL)`. .NET's virtual call stubs load a token with `mov rax, 0x050F_0000_00nn`-like numbers (type id, slot). `jit.rs` looks for `0F 05` after a `mov eax, nr` up to 24 bytes before and did not see that the `B8` belonged to `48 B8`, the 64-bit form, whose own bytes these were.
It put `0F 0B` there, and the stub asked for a type that does not exist. Seen from the disassembly of the callers; confirmed as jellyfin passes since. A `mov rax, imm64` whose top bytes are zero is now decoded as one (unit test `finds_calls_not_tables`).
**D169** Reports: `/.dockerenv` exists; `diverge.py` shows for a hanging program what each thread is in; `strace::watch` asks a thread that makes no call where it is (with `interrupt`, the way signals come in: no thread of another process is touched); `strace::fault` prints faults that the program handles itself. The sweep's report names the processor.
**F146** SQL Server, next: SIGSEGV at `mov rsp, [rcx]`, rcx = 0. Its libraries are Windows programs in `.sfp` files, which read their own thread block with `mov rbx, gs:[0x30]`; ours read the TEB of Windows. arch_prctl(ARCH_SET_GS) only stores the number; it now says so with `WINLINUX_WARN`. It also maps a page at 0x7ffe0000, where every Windows process has KUSER_SHARED_DATA. Plan: HANDOFF §9.
**F147** mono (`mcs`) hung in the sweeps of `...0x400000000000` and `7d96599`, each time also in the second, traced run: the finalizer thread in its own code, the main thread waiting for it. In the next two sweeps it passed, five rounds in 6 s, with no change to the engine that could explain it. Not explained; the processor of the runner is a guess.
* My own mistake: two names in `[sweep: ...]` that do not exist stopped a whole run. `sed 's/|.*//' scripts/sweep.sh` shows the names.

### Session 15, 2026-12-25, later: SQL Server runs

**D170** `gs:` belongs to the guest. Windows needs the real one for its TEB, so the rewriter treats `gs:[...]` like `fs:[...]` (D-G24): the stub takes the guest's base from TEB slot 60, which `winlinux_resume` loads from `regs.gs_base`. SQL Server's DLLs have 86,444 such places and no `syscall`. Fixture `gs`.
**D171** `userland.rs`: code of a Windows program (a file that is not ELF, or anonymous memory that starts with `MZ` and `PE`) gets another page in place of 0x7ffe0000, KUSER_SHARED_DATA, whose address is always a constant in the code (14,540 times in SQL Server 2022). Tried first and wrong: letting the program's write to that page succeed without effect; ntdll reads the values back in 538 places.
**F148** A short site right behind another patch window got no window of its own. It extends forward now (`plan.rs`, `edge`); `fs:` and `syscall` sites of all programs gain from it.
**F149** SQL Server reads its DLLs into anonymous memory with pread and makes that executable; only memory that starts with an ELF header was looked at. TlsGetValue has the form `gs:[index*8+number]`.
**F150** The handler that repairs FS decoded the instruction at the faulting place also when the jump there was the fault, and faulted itself: the report then named winlinux.exe.
**F151** A thread jumped into its heap. Its kernel of Windows in a library keeps its own books of the address space and maps with MAP_FIXED wherever they say that nothing is, also over our stubs behind each DLL. On Linux each of its processes has a window of 2 GiB, filled from the bottom; the highest use seen was 0x79690000. `map_near` puts the stubs at the top of that window after `keep_out`.
Three wrong ideas before it (exceptions of Windows on the guest's stack, `iretq`, a wrong context) had cost time. A list of the calls right before the fault showed it at once: `mmap(0x1013f0000, ..., MAP_FIXED)`, then a jump to 0x1013f0150.
**F152** The .NET Framework in it has 15 `mov reg, gs:[0x1480]`, checks at start that they are still that, and puts the right number in; it also compiles such reads. The rewriter leaves those 15 alone. `mem/jit.rs` replaces their first two bytes by 0F B9 or 0F FF (undefined, says which half of the registers) when a page runs after a write, and gives them back before the next; the handler does the read. shortcut: some microseconds each.
**F153** SO_REUSEPORT on a bridge: `0.0.0.0:135`, then `[::]:135`. Port 135 is held by Windows itself, so ours is another one there, and a socket that was moved like that was not known as one that shares; also IPv4 and IPv6 were looked up under different names. Fixture `net` has both (on Windows' own network 135 is refused, as before).
* The test `reserve_early_reports_a_taken_range` failed once in CI because Windows had something at the one address it tried; it tries several now.

### Session 15, 2026-12-25, evening: sanitizers, 21 more images, ping

**D172** The arena is 3 TiB from 0x7a00_0000_0000 on, a position-independent program is near 0x5600_0000_0000 with its heap behind it (`place_program`), as on Linux. Before, all was in 16 TiB from 0x6000_0000_0000 on. AddressSanitizer keeps its heap at 0x5000_0000_0000 (before 2023 at 0x6000_0000_0000), ThreadSanitizer accepts programs only at 0x5500..0x5680 and libraries from 0x7a00 on.
**D173** A MAP_FIXED mapping of 1 TiB or more need not be free on the host (`ensure_most`): shadow memory is terabytes at fixed places, also where Windows has heaps and DLLs, and is used only for addresses that are the program's own. What cannot be reserved is noted as mapped; `commit` reserves pages that are used after all. Fixture `shadow`, tests `asan`, `tsan`, `gorace`.
**D174** `icmp.rs`: sockets with IPPROTO_ICMP (raw and datagram) are a UDP socket of Windows' connected to itself; echo requests go out with IcmpSendEcho, which needs no administrator, and the answer is sent into that socket. Before, `ping` and Java's `isReachable` worked for administrators at most.
**D175** Container ids are random. They were the clock, so two that start in one tick would have shared a directory.
**F154** Dovecot passes a connection to another process and compares its inode number there. Ours was made of the Windows handle, so it differed after fork and SCM_RIGHTS. It is now a number of its own among the options, which both copy.
**F155** `getsockopt(IP_OPTIONS)` of a socket without any is of length 0. We gave four zeros; sshd closes connections that have IP options.
**F156** `lseek` on a socket is ESPIPE; we said 0.
**F157** `winlinux run` ended with "claim container: ... used by another process (os error 32)" once more (F112), at `owner.lock` of a new container. None of our own code can hold that file then: `sweep_containers` leaves young directories alone, `collect_blobs` cannot run beside a claim. Not proven: a virus scanner looks at the new file. The claim waits up to 2 s now and says so with WINLINUX_WARN.
**F158** Two fixtures raced: `sysvipc` gave a forked child 30 ms, `conform` a new thread 100 ms to be asleep. A child that comes later gets EINVAL instead of EIDRM on real Linux too (tried). Both now say when they are about to sleep. For `conform` this is inferred: if its futex part fails again, look at `futex.rs`.
* A guest fault in the log of `conform` at an address of the program that is "unmapped" is part of the test (`execs`: a broken ELF is found after the old program is gone).
* s6nginx cannot be recorded in a cloud session: Docker there has no IPv6 and nginx wants `[::]:80`. pihole needs `STRACE_OPTS=-D` (its init must be PID 1).
**D176** A static program that maps code (`mmap` or `mprotect` with PROT_EXEC) gets it as it is in the file. Our changes (`syscall` to a jump) are made when the code first runs: until then its pages may not execute, and the fault leads to `memory::first_run` (`mem::LATER`, `patch_late`). Valgrind maps programs and libraries itself and translates what it reads there; it read our jumps and followed them into memory that it did not know. Programs with an interpreter are not affected, so an ordinary start costs nothing. shortcut: a program that reads its code after it ran sees the changes.
**D177** The registry client asks Windows for the root certificates (`RootCerts::PlatformVerifier`). It brought Mozilla's list, with which schannel refused gcr.io, and which knows nothing of the certificate that a company's proxy or virus scanner uses.
**D178** `IcmpSendEcho` gives nothing in the sandbox (restricted token, low integrity: the ICMP device refuses it). The supervisor asks (`ping` of broker.rs). Corrects D174.
**F159** A forked child opened its pty again by name, while fork had already returned in the parent. sshd closes the slave right after fork, and for a moment nobody held it: the master saw a hang-up, sshd closed it, and the output of `ssh -tt` was lost. The child gets the handles of the section and of the event that says "open" now, as with pipes. Fixture `pty`.
**F160** On the Windows runner `diverge.py` named errors after Python's table, which has other numbers there (61 is not ENODATA): reports listed calls that ended the same. The table is in the script now.
* **D179** Sparse files (`engine-vfs/sparse.rs`): a file gets NTFS holes only where that saves space
  (ftruncate or a write 64 KiB or more behind its end, PUNCH_HOLE); st_blocks, SEEK_DATA and SEEK_HOLE
  tell of them. What a program writes into a hole through a mapping is unknown to Windows until the page
  is written back, so such a file is marked (NOT_CONTENT_INDEXED) and counts as all data from then on.
  Size limits still count holes. NTFS gives the first unit of an empty file space with its first bytes,
  wherever those are: SEEK_DATA then says 0, as it may.
* **D180** The error queue of UDP sockets (`errqueue.rs`: IP_RECVERR, MSG_ERRQUEUE) knows only "port
  unreachable": Winsock names no other ICMP message. `/proc/net/{snmp,sockstat,unix,arp,...}` and what
  sysfs says of interfaces are in `procnet.rs`; ss gets the inode numbers of other processes' sockets
  through `procask.rs`.
* **D181** The vsyscall page (glibc before 2.14, static Go of old): nothing is mapped there; the exception
  handler answers a call of its three addresses, and `/proc/self/maps` has the line, by which glibc 2.12
  decides (CentOS 5).
* **F161** Free Pascal pads functions with zeroes; decoded, `00 00` swallowed the `push rbp` behind it, so
  `judge.rs` took the code around `syscall` for a table and left it: the call went to Windows' own kernel
  and gave 0xC0000005 for `fork`. Zeroes behind a ret or jmp are now padding up to a multiple of 16
  (`plan.rs` `sweep`). The corpus check found 90 more calls in 2712 files and no new error.
* **F162** QEMU's user mode reads `err` of the ucontext (bit 1: a write) and `trapno` to tell a write to
  code that it has translated from a real fault. Ours was always 0. Now trapno, err and cr2 are those of
  the processor (fixture `sigerrs`).
* **F163** Aerospike wants 15000 file descriptors; Docker gives 1024 by default since version 29, and so do we:
  the test sets `ulimit -n`, as its users do. It also reads `/sys/.../cpuN/node0/cpuN`: links added.
* **F164** F147 explained: Mono's trampolines are `call`, then a byte and the address of a method, and never come
  back. For the heap address 0x5600_0105_0FE0 those bytes decode as `or al, ah; syscall`; `mem/jit.rs`
  followed the code behind the call and wrote `ud2` into the address. Whether that happened depended on where
  the heap was, hence the hang that came and went; now it was a crash whose report had the address with 0F 0B
  in it. Behind a `call` a `syscall` counts only if something loads its number again.
* **F165** A forked child knew the port of an inherited socket but not the address that `bind` had asked for, so on a
  bridge network `getsockname` said the container's own address instead of 0.0.0.0. nginx (USR2, binary upgrade)
  finds its inherited sockets by that name, did not, and bound them anew: EADDRINUSE. `Sock.bound` is in the
  snapshot now (`fork.rs`), fixture `net`.
* **D182** Wine's ELF half gets the moved page of KUSER_SHARED_DATA too (`userland.rs` `move_page_of_wine`, D170): in
  files `.../wine/...so` the address 0x7ffe0000 is changed in code (`mov [rsp+n], imm32`, `movzx r32, [r64+0x7ffe0274]`)
  and in variables that hold it (newer Wine has a static pointer; that part has only a unit test). Such code is
  copied and patched for each process, not shown from the image. Wine 1.8.7 (`tianon/wine:64`) sets up its prefix,
  runs `cmd`, child processes and the registry.
* **D183** `PAGEMAP_SCAN` (ioctl of /proc/PID/pagemap, Linux 6.7; `procself.rs`), fixture `conform`. Only code of a file
  counts as "as in the file" (PAGE_IS_FILE); other private pages of files count as changed, since we do not know
  who wrote to them. smaps says nothing of our stubs and calls patched code Private_Clean.
* **F166** CRaC (`crac` in sweep.sh) does not restore. Checkpointing works. What stands in the way, from the Linux recording:
  (a) the restorer copies the text of libwarp.so out of memory to 0x8_01f7_1000 and runs it there: the copy has our
  `jmp` to stubs that are not in reach any more. Way out: recognise the copy (same length and bytes as a mapped file's
  code) and read the file's bytes into it; (b) stubs for that copy have no place: Java's heap ends at 0x8_0000_0000 and the
  restorer maps the 4 GiB behind itself with MAP_FIXED. Way out: only `ud2` there, if the code needs no `fs:`;
  (c) it maps the libraries in ascending order with MAP_FIXED, so stubs right behind one are overwritten by the next.
  Way out: put them above the arena (0x7d00_0000_0000). All three are built now (D184 to D186); see there for how far it gets.
* **D184** Stubs of a process that is restored: a MAP_FIXED mapping of a file's code where nothing was makes `stubs_away()`
  put all later stubs behind the arena, where no program maps. A copy that the program makes of a file's code and then makes
  executable is read from the file again and gets `ud2` only (`copy_of_code`, `rewrite_copy`). In a static program code is changed
  when it first runs (`patch_late`), so there the copy has to be looked at **before** that: `s3-jit-fixture` failed for it on Windows at `11ed24f`.
* **D185** The program is told its own address behind a system call, not the one in our stub (`cpu.rs` `shown_rip`: signal frames, ptrace,
  seccomp's data), and one that it hands back is turned round (`real_rip`: sigreturn, PTRACE_SETREGS). CRaC saves those of all
  threads; in the restored process the stubs are elsewhere, and all of them jumped into nothing. Such a stub has the address behind
  its jump to the entry. Fixture `sigerrs` (`interrupted_at`), unit test `a_place_in_a_stub_has_one_in_the_program`.
* **D186** A MAP_FIXED mapping of 256 MiB and more takes what is free (`mem.rs` `ensure_free`): somewhere in Java's old heap range
  Windows may have a few pages of its own. A page that is really used there still gives ENOMEM.
* **F167** gradle had never passed on Windows (three sweeps), and nobody had noticed (`tests/sweep-windows.tsv` shows such things now): it lists `/proc/self/map_files` to see whether the C library is musl. There was
  none, so it loaded the library for glibc. The directory is there now (`memory.rs` `map_files`, fixture `conform`). `diverge.py` had that call as
  its first item; the log of the test itself showed only the end of a stack trace.

### Session 17 (2026-12-25): the red step of `2c2e232`

* **F168** `s3-postgres` failed at `2c2e232` because the step gave the server 4 s to end, and its last checkpoint waits for the disk. A fault of the test. Cause card:
  1. *Cause:* fsync in the shutdown checkpoint. Linux sets it no time limit either; the step's `sleep 4` did.
  2. *Proof:* (a) On real Linux (Docker, `--device-write-iops /dev/vda:12`) the old step fails with the same signature: exit 1, both queries right, nothing
     on stderr, `checkpointer performing shutdown checkpoint` in state D, `sync=3.499 s`, down 5.1 s after SIGTERM; at 60 and 30 writes a second 1.0 and 2.0 s, unlimited 0.01 s.
     (b) On Windows (probe, run 51772811391, the step's own waits, 239 rounds): from request to end 0.04 s on average on a quiet machine (max 0.08), 0.89 s (max 1.86) beside
     containers that write and sync, with the engine of `107251f` 1.14 s (max 2.72): no regression. No server hung in these and 268 shutdowns of run 51769105281.
     (c) stderr of a container does get into a step's log (`NativeCommandError` in older gate logs; F53 is only about captured output of `cargo test`), so an empty log meant: the queries worked.
     *Inferred, not seen:* that the disk was that busy in the red run itself. Its duration was not logged, and its artifact could not be read from the session.
  3. *Change:* `scripts/init.ps1` only: the step waits for "ready" and for the end, up to 60 s each, says how long the end took, and shows processes and log when it fails. It demands the same as before:
     both sums, `system is shut down`, no process left. Tried on Linux: passes at 12 writes a second; still fails for a server that does not end or was killed.
  4. *Who else:* no engine code. `s3-redis-bgsave` (`sleep 1.5` for a dump to disk) has the same kind of wait and has not failed yet.
  5. *Check:* `scripts/pg-rounds.sh PORT` times the phases of one round.
* **Wrong turns.** Three agents read signals, sockets and start-up for a race and found none for this failure; reading could rank the causes, not decide. The first probe seemed to reproduce it (40 of 308 rounds red):
  `winlinux run` uses the host's network, so three containers at once fought for port 15432, and one psql was answered by its neighbour's server. **Several servers at once in a probe: a port for each.**
* **F169** (found by reading, by two agents independently; not run, **open**) A signal to a process that was just forked can be lost, or end it. `Process::run` starts the mailbox (`lib.rs`, `sigbox::listen`)
  before the main thread is in `gthreads` (`guest_loop`). Until then `discards` looks at the listener's own mask (0) and throws away a blocked SIGURG, SIGCHLD or SIGWINCH, and `blocked_everywhere` says no, so that a
  blocked SIGTERM or SIGUSR1 ends the child after 200 ms. Linux keeps both pending. Change: enter the main thread (handle 0, ctx 0) before `listen`, as `spawn_thread` does. Concerns every fork child, first
  supervisors with sigwait or signalfd. Check: a fixture that blocks SIGURG and SIGUSR1, and 1000 times forks and signals the child at once, which looks at `sigpending`. Touches fork: alone in a batch.
* **F170** (found by reading, not run, **open**) `Sock::leave` (`tcp.rs`) runs when a parent closes its copy of a socket that a child still uses. With TCP_LINGER2 below 60 s it calls `shutdown(SD_SEND)`,
  which cuts off the child too. Linux does nothing before the last close.
* **Step 0 closed.** The user merged pull request 2 at 12:03 UTC; that push ran gate (158 steps), LTP, containerd and both reference workflows on `2a3129f`, all green, with the tree of the branch. LTP: the same 918 tests as
  at `2c2e232`, where the table said 917 (it left out the one that passed when run again). A second set of runs, started by hand 40 minutes later without looking at `main` first, was cancelled: **`git fetch` and look at the runs of
  `main` before you start one.** The 20 images of level 2 were not run, as in the full runs before; step 5 does that.

---

# HANDOFF.md as it was before step 1 of docs/PIPELINE.md (2026-12-25, `1ea80ca`): the sections that were shortened

Paths are the new ones. Its numbers of images are older than `tests/status.tsv`.

### old §2. What is implemented

All tickets but S6-03 (conformance, goes on) are done. Status per ticket:
`.harness/feature_list.json`.

| Area | Works |
|---|---|
| Images, storage | pull (digest-checked, gzip/zstd, `docker login` credentials, retry and resume), blob store, redb layers, overlay with whiteouts, volumes, tmpfs, bind mounts, save/load/commit/export/import/push, blob collection (`winlinux prune`); small files in the database (`body.rs`, D149); files with holes (`sparse.rs`, D179) |
| CPU, memory | ELF loader, syscall and `fs:` rewriter with cached plans, 4 KiB VMAs, shared mappings at any page (placeholders, D132), large programs shown from the image (D151), large mappings committed when touched (D152), mremap, madvise, mlock, mseal, membarrier, memfd, code that a program writes itself (JITs with raw `syscall`, `mem/jit.rs`, D145), vDSO (D158), patched code shared by the processes of a container (`prepared.rs`, D157) |
| linux/arm64 | `--platform linux/arm64` for `winlinux run/pull` and `docker run/pull/build`: an interpreter (`engine-cpu/src/a64`, D146) with AES and SHA, and a JIT for hot blocks that is 4 to 9 times faster (`a64/jit.rs`, D153), also for division, FP, SIMD and exclusives |
| Processes | fork/exec/wait, clone3, pidfd, threads, futex (incl. PI), signals with async injection and real-time queues, job control, sessions, /proc (also of other processes: `procask.rs`), rlimits, timers (also on CPU time), ptrace (real `strace -f` and `gdb` work, D142) |
| I/O | pipes, FIFOs, poll/select/epoll (incl. EPOLLET), all event-driven, eventfd, timerfd, signalfd, inotify, splice, locks, ptys, console, SysV shared memory (D133), semaphores and queues, POSIX message queues, Linux AIO; guest pipes are our own rings (`ring.rs`) |
| Network | TCP/UDP/IPv6, host and bridge networks (isolated from each other, `--internal`; 127.0.0.1, ::1 and the own address each with their own ports, D168), `-p`, container DNS, NETLINK_ROUTE dumps, ping (D178), the UDP error queue (D180), AF_UNIX with SCM_RIGHTS |
| Containment | restricted token + supervisor + broker, a SID per container and per volume, disk and tmpfs size limits (ENOSPC, real `df`), job limits with real cgroup files, DAC permissions, capability model, `--cap-add/--cap-drop/--privileged`, seccomp filters, Docker's default profile (D154) or your own, no-new-privileges, chroot; no process has a handle to read or write the memory of another (D159, D161) |
| Docker | `winlinux-dockerd.exe`: the real docker CLI and compose work (run, exec, attach, tty, cp, logs, events, stats, pause (`job.rs`), OOMKilled, log rotation (`logfile.rs`), networks, volumes, healthchecks, restart policies, plain `docker build` and `compose build` over BuildKit's protocol (D140), here-documents, secrets, `RUN --mount`) |
| containerd | `containerd-shim-winlinux-v1` and snapshotter: `ctr run` works with containerd 2.0.7 and 2.4.3 on GitHub's Windows runner (`docs/containerd.md`) |

About 88 % of the goal (estimate: common images 95 %, exact Linux behaviour 80 %, Docker integration 89 %, security 69 %,
arm64 80 %, self-modifying code 90 %; 25 of 26 tickets). What is on which branch: §11.

### old §3. Environment and toolchain (not obvious)

- Windows 11 Pro, 8 cores. **No MSVC, Windows SDK, WSL, Docker, gcc or clang.** Rust with
  `x86_64-pc-windows-gnu`, version pinned in `rust-toolchain.toml` only.
- **No dependency with C code** (ring, aws-lc, zstd-sys, anything with `cc`), **none with
  raw-dylib**. Signs of raw-dylib: "error calling dlltool" in the build, or a crash at startup in an
  unknown module. `vendor/windows-link` replaces windows-link for this reason, and `schannel` is
  pinned to `=0.1.27`. Pin an older version or avoid the crate (F4).
- Linux fixtures: `tests/fixtures/*.rs`, built with rust-lld by `scripts/dev/build-fixtures.ps1` into
  `target/fixtures/NAME` and `NAME_nopie`; add new ones to `init.ps1` (`run_fixtures.rs`, that is `cargo test`, only runs those that
  do not fork). A fixture also runs on real Linux in CI: assert only what Linux does.
- Bash tool: put `MSYS_NO_PATHCONV=1` before `winlinux.exe` commands with Linux paths; host paths for
  `-v` as `D:/...`. Its safety check refuses `rm` inside `sh -c` strings: use `unlink`.
- PowerShell 5.1 drops double quotes in arguments of native programs: write gate commands without
  them (F46, F66). Step logs in `.harness/logs/` are UTF-16: `tr -d '\0'` before grep; stderr is not
  in them (F53).
- Data: `%LOCALAPPDATA%\winlinux`, or `WINLINUX_ROOT`. Use a root of your own to test prune/rmi.
- **The machine above is out of use for now** (F121): its Sophos reported winlinux.exe as "Creds_4a (T1003.001)", credential dumping, on
  2026-12-24, and the local repository is gone. Do not run or copy the exe there until its administrators have allowed it. Work from
  a Linux machine instead: `scripts/dev/cross.sh build|clippy|test|fixtures` (comments in the file), Windows only in CI (`gate`, §10).
  A new cloud container needs first: `scripts/dev/cross.sh setup` and a running `dockerd` for the fixtures.
- The release exe cannot be rebuilt while a winlinux or dockerd process runs (F63). `timeout` in Git
  Bash can leave processes behind (F19): stop only those you started.
- 25 GB of commit in total: heavy images (elastic, wordpress, mongo) alone or with `sweep.sh -j 2`,
  else Windows error 1450 (F62).
- `cargo test -p docker-api` needs `WINLINUX_EXE` = the release exe (F57).

### old §6. Commands and debugging

- Quick gate, before each commit: `powershell -NoProfile -File scripts/ci/init.ps1`, must print
  `ALL GREEN`. `-Stage 5` adds all real-image steps, `-Stage 6` arm64. Real programs: `bash scripts/ci/sweep.sh -j 2 [NAME...]`
  (`elastic` alone, about 150 s).
- **An image fails: do not guess.** `[sweep: NAME]` in a commit message runs it on Windows, traces it and says where it first differs from Linux (`docs/archive/FASTER.md`, E3, E5).
- `winlinux run --strace IMAGE CMD`: every syscall as `[strace PID TID] name(paths, fd<file>, ...) = result`; a last line that ends in `...` is where a thread
  is blocked. `scripts/debug/diverge.py tests/truth/images/NAME.gz OUTPUT` compares it with Linux. `WINLINUX_WARN=1`: unimplemented calls. `WINLINUX_TIMING=1`: fork/exec phases.
- One fixture: `winlinux run --security-opt seccomp=unconfined --host-elf target/fixtures/NAME alpine:3.20` (some need calls that
  Docker's profile refuses), parameters with `-e K=V`.
- Something fails only here and not without `--security-opt seccomp=unconfined`: see `seccomp::profile` (D154).
- Hang: first `scripts/debug/stackscan.ps1 -ProcessId PID` for each winlinux.exe of the container, while it hangs. A Go
  program prints its goroutines on `winlinux exec CID kill -QUIT PID`. `--strace` can hide a race (F95).
- Only fails in the sandbox? Compare with `WINLINUX_NO_SANDBOX=1` (for `run` and `exec`). Who denied
  it: `cdbX64.exe -p PID -cf scripts/debug/nt-denied.cdb < /dev/null` (F73).
- Races: `scripts/debug/stress.sh 10` (F90). A failure in 1 of 40 runs is a bug, not noise.
- CI (LTP, fixtures on real Linux) and how to read its results: §10.

### old §7. What remains

Letters A to F are the issue numbers used in `docs/archive/research/`. Details and designs for each line:
`docs/REMAINING.md`, section in brackets.

**Tickets**
- S6-03 conformance runs: LTP and gVisor run in CI; numbers in §10, reasons per test in the CI results [5]
- S6-02 linux/arm64 runs, with a JIT; left: the containerd shim, ptrace, FP16 [8]

**Security, do not run images you do not trust** (D120 to D123)
- A container can reach the host's loopback and LAN (needs a WFP filter, administrator rights).
- Without `--storage-opt size=` a container can fill the disk; volumes never have a limit (as Docker).
- It can hold named mutexes that all containers share, and so block others.
- Fixed in session 13 (F104, D137): a container could end the user's own programs through the logon SID in its token.
- Planted links are refused (test with junctions; file symlinks need a right this machine lacks).
- Bridge networks are kept apart by the sender's own engine: a hostile container can cross them (D127)

**Speed**
- Still looked at every 10 ms: pipes that are full, ptys, inotify, the console (D124)
- Files over 16 KiB, or written more than twice by one descriptor, still cost 1 to 1.5 ms each to create or open (NTFS, virus scanner); the rest is a commit of 0.3 ms per change (D149).
- B1 fork + exec about 28 ms, 0.12 s with 300 MB of memory (D139) [4]; B14 `fs:` stubs 2.8 times slower [9]
- Next for exec: tell the parent of the exit before Windows takes the process apart (5 to 8 ms) [4]
- D159 costs (CI, against `56a00f7`): 0.7 to 1.2 ms per fork of 5 to 8 ms, and 27 to 47 ms more for a fork with 300 MB (39 -> 65, 45 -> 80, 76 -> 122 ms). Smaller windows, or both sides copying at once, give only 6 % of that back (measured 2026-12-24); it takes copy-on-write between the processes

**Correctness, larger**
- Large shared libraries with code (libjvm, libLLVM) are copied by each process; programs are not any more [9]
- D3 decoding: data inside `.text` is told from code since D162; a sweep that starts wrong can still miss a system call [9]
- C16 cause of the redb hang between processes unknown, avoided by the gate [10]


**Smaller gaps** by area: [10]. dockerd (`build -o`, cache export, swarm): "Shortcuts" in
`docs/docker-api.md`.

**Seen, not explained**
- A process that is watched by the supervisor (D150) cannot be opened with cdb: use `WINLINUX_NO_SANDBOX=1` to debug the engine.
- `-m 64m` is too small for a shell pipeline (what each process commits was not measured).
- `ubuntu` in the sweep once failed with "Temporary failure resolving" while the WiFi changed. If it
  comes back on a steady network: `--strace`.

### old §8. Research

`docs/REMAINING.md` is the research for the open work, cropped from the original document
and corrected with what we measured. The notes per area behind it (`A-io-ipc`, `B-process-signals`,
`C-filesystem`, `D-memory-cpu`, `E-F-tty-containment`) also describe work that is done since: read
only the section REMAINING.md names, and check the code before you believe an "open" there.

### old §9. Next steps

**The order of work is `docs/PIPELINE.md` §5** (adopted by the user on 2026-12-25): take the step marked **next**. No new images and no features until its step 5 is done.
The list below is background and the material for step 6.

**Next: step 1** of `docs/PIPELINE.md` §5 (move files, pin the Rust version, take generated files out of git). Step 0 is done: `main` at `2a3129f` holds all engine code, and its full run is green.
- Begin from `main`. Pin Rust to a version whose clippy passes: the full run of `2c2e232` used 1.101.0, the cloud container had 1.100.1; both pass.
- The next full run (level 2) not before 2026-12-26, 12:03 UTC. A merge into `main` with changes in `crates/` starts one by itself: do not start another by hand for the same code.
- Open faults of the engine, found by reading, material for step 6: F169 (a signal to a child that was just forked), F170 (TCP_LINGER2 after fork). `s3-postgres` is settled (F168).

**What the user wants (2026-12-24):** all images run, whatever it costs in performance; the cause of a failure is shown by tools, not guessed; little GitHub: **never all of the
nearly 150 images there**. How: `docs/archive/FASTER.md`. gVisor and LTP cases only as far as an image could need them. Out of reach without a Linux kernel: modules, eBPF, KVM, real mounts.

**Where it stands (session 15, 2026-12-25).** `scripts/ci/sweep.sh` has 197 tests, 154 of them recorded on Linux. Every image that failed at `40b7b2a` has passed since, and so have the 48 added after it
(each in a sweep of its group, not all with the newest engine). Left or doubtful:

a. **mssql (SQL Server) answers a query since `87c125e`** (70 s with its start; D170, D171, F148 to F153): the last image without a pass. It brings a whole Windows userland, which `userland.rs`, `mem/jit.rs` and the `gs:` part of `rewrite.rs` make possible.
   Wine itself runs too (1.8.7; D182). Not tried: SQL CLR, Agent, full text search, a database under load.
b. **The bytes of a `syscall` in data** are what most of the hard failures were (F134, F161, F164): a table that is patched breaks the program, a real call that is
   taken for data runs into Windows' own kernel. mono's hang (F147) was the first kind. An unexplained crash or a call that returns 0xC0000005: look there first (`plan.rs`, `judge.rs`, `mem/jit.rs`), and run `scripts/dev/corpus.sh IMAGE`.
c. **Where memory lies changed (D172):** programs near 0x5600_0000_0000, all else from 0x7a00_0000_0000 on. gcc's sanitizers and `go build -race` run since. If a program with addresses of its own fails, look at `ARENA_BASE`, `PROGRAMS` and `ensure_most` in `mem.rs` first.
   `winlinux: owner.lock of ... could be had after` in a log means that F157 happened again and the wait helped.
d. **Known not to run:** `tcpdump` (needs AF_PACKET) and `crac` (Java's checkpoint: saves, does not restore; three causes and ways out in F166).
   Still to do: the tests without a recording, on a machine with Docker and internet; and new images in groups of 10 to 15 with the tools of `docs/archive/FASTER.md`, §4.
e. gVisor's group of POSIX ACLs (30 cases, D163) has not run since it was built.

Further, as before:

0. **Only a person with access to the company's Sophos Central can say what exactly triggered Creds_4a** (threat graph of 2026-12-24 07:10): the cause we removed
   (D159, D161) is inferred. If it names another program or call, start there.
1. `git switch main` (all of session 17 is merged), `git log --oneline -8`, `git status`. `docs/archive/archify/` and
   `.harness/{sweep,ci-mem,ctr2}/` are leftovers that the last commit of `s14` added; nothing needs them. Run the quick gate, or `scripts/dev/cross.sh clippy`, `test`, `fixtures`.
2. Read the CI results of the last push (§10), first `gate`: it is what the Windows machine did. **Push in batches**, not to try something: a push that touches `crates/`
   starts 15 runners, and we do not want to be blocked for abuse. `[skip ci]`, `[sweep: NAMES]` and `[gate: REGEX]` in the message make it less (§10). What fails in `linux-reference` is a fault of the fixture, not of the engine.
3. After each merge of a branch: build, the fixtures, quick gate; after the last one `init.ps1 -Stage 6`.
   Change `main` only when the user says so, and only to a commit whose engine code passed a full run (level 2).
4. Pin tests that passed in two rounds: 7184 cases of gVisor are in `tests/conformance/gvisor.txt` (`67cd97f` and `6de103a`). LTP is pinned up to `9519b1c`.
5. Then the largest groups of failures (§11, "Work left by group") and §7.

**Several agents at once** (worked in session 12): rules in `docs/agent-brief.md`; give each one its own area and
`isolation: worktree`, and tell it to run `git merge --ff-only main` first. Limits measured: 8 building agents bring this machine
to 100 % CPU, a `git status` then takes minutes, and time-measuring tests lie. 4 or 5 are better. Merge each branch
as soon as its first commit works: eight unmerged branches at the end are the price of not doing that.
`init.ps1 -Stage 5` uses fixed names (port 23750, pipe `wl_gate`): only one at a time. Agents share one scratchpad folder:
each needs a subfolder of its own. Stop processes with PowerShell `Stop-Process -Id`, not `taskkill /F` from Git Bash (F95).

### old §10. CI on GitHub: how to read results and logs

(On the Windows machine; a cloud session has `gh api`, and pushes itself.) There is **no `gh`** on this machine. `git push` needs the user's saved GitHub login, which **works in the user's own terminal, not in ours** (2026-12-23): it hangs or says
"user interactivity has been disabled". Test with `GCM_INTERACTIVE=never GIT_TERMINAL_PROMPT=0 timeout 60 git push`; only the user can
sign in again (one `git push` in their own terminal). The repository is public: states and
**annotations** can be read without a login, but log files and artifacts cannot (HTTP 403). So every workflow writes
what matters into annotations. If a new workflow or step can fail, make it do the same, else its reason is lost.

**The tool:** `scripts/dev/ci-results.sh`

```
bash scripts/dev/ci-results.sh COMMIT              # states of all jobs of that commit, 1 request
bash scripts/dev/ci-results.sh COMMIT .harness/ltp-NAME SUITE   # annotations of one workflow run into NAME/<job>.txt, 1 request PER JOB
                                               # SUITE: last column of the states
```

- **60 requests an hour** for this machine, all agents together. A full LTP fetch costs 14. Look at states every 3 to 4
  minutes at most, fetch annotations once, when all jobs are `completed`. How many are left (this costs nothing):
  `curl -s https://api.github.com/rate_limit`. When they are used up, the script prints a Python `JSONDecodeError`: that is
  the limit, not a failed run.
- Only a commit that was the tip of a push has runs. `completed success` of the LTP jobs only means that no pinned test
  broke; the failures are in the annotations.
- `.harness/ltp*/` is ignored by git (main checkout). `ltp`, `ltp2`, `ltp3`, `ltp4` are the rounds below, `ltp-gvisor/results.tsv` the
  first gVisor round.

**Rounds so far**

| Commit | LTP, of 967 | Other |
|---|---|---|
| `a162507`, `3dd11cb` | 575, 577 | |
| `6f17dd9` | 576 | F96 fixed, also seen on AMX |
| `787b153` (memory, containerd) | **598**, nothing lost | containerd 2.0.7 and 2.4.3 pass; fixtures pass on real Linux |
| `8cc7387`, `96015aa` (`wip/s13-lead`) | not run (`wip/**`) | all fixtures pass on real Linux |
| `67cd97f` (`s12`, all of session 13) | **812**, nothing lost; 575 + 23 pinned | containerd passes; gVisor **7200 pass**, 2404 fail, 145 hang, 202 crash, 2876 not run; fixtures: only `inotify` failed (F111, fixed after it) |
| `651f3b9` (`s12`, last of session 13) | 811 | after it the 214 tests that passed in both rounds were pinned (812 in all) |
| `9519b1c` (session 15, `s14` with D159) | **906**, nothing lost; those that passed here and at `56a00f7` were pinned (888) | containerd passes; gate: four steps failed, all fixed after it; nobody of ours opened lsass.exe |
| `3a56564` | **911**, 16 fail, 2 hang, 38 skip | containerd and all fixtures on real Linux pass |
| `a99fbd6` | **912**, nothing lost | containerd and all fixtures on real Linux pass; the first gate that ran to its end: all steps but three (see the archive) |
| `d801378`, `fca2a0a` | **914**, nothing lost (`epoll_pwait03` passed only when run again) | containerd and all fixtures on real Linux pass; gate of `fca2a0a`: all steps but `s3-restart-fixture` |
| `b5e00d6` | 912, nothing lost (`epoll_wait02`, `epoll_pwait03` only when run again) | **everything green, the gate too (ALL GREEN, first time in CI)** |
| `3b4501d` (D161) | 912, nothing lost (three only when run again) | **everything green, the gate too**; none of our exes imports ReadProcessMemory or WriteProcessMemory |
| `40b7b2a` | 912, nothing lost | everything green, the gate too; **sweep of 149 images: 148 pass in Docker on Linux, 135 of those here**; reasons of the 13 in the archive (F134 to F136) |
| `7b0abb8` | broken by F137 | sweep: 60 pass, 59 fail, then stopped; etcd, aspnet, pandoc and syncthing pass now; the gate was stopped |
| `6de103a` (gVisor only) | | **11,090 pass**, 859 fail, 33 hang, 1 crash, 784 skip, 644 not run |
| `078bf66` (end of session 15) | **916**, 2 more when run again, 12 fail, 3 hang, 34 skip; nothing pinned lost | **everything green, the gate too**; containerd and all fixtures on real Linux pass; sweeps of named images before it: 19 of 19 pass |
| `373b72f` (48 more images) | **917**, 2 of them when run again, 14 fail, 2 hang, 34 skip; nothing pinned lost | **everything green, the gate too**; containerd passes; of the 48 new images only mssql fails |
| `3659f6e` (SQL Server runs) | **918**, 1 of them when run again, 13 fail, 2 hang, 34 skip | **everything green, the gate too**; containerd passes; sweep of 15 images that use what changed: all pass, mssql for the second time |
| `2c2e232` (the 11 commits after `3659f6e` and a fix for clippy) | **917**, 1 of them when run again, 12 fail, 2 hang, 26 skip | gate: all steps but `s3-postgres` (§9); containerd and all fixtures on real Linux pass |
| `2a3129f` (`main`, session 17; same engine code) | **918**, 3 of them when run again: the same tests as at `2c2e232`; nothing pinned lost | **everything green, the gate too** (158 steps); containerd and all fixtures on real Linux pass |
| `76282ba` (gVisor, engine of session 11) | | 4549 pass, 3792 fail, 161 hang, 21 crash, 625 skip, 4265 not run |

**What the files contain** (`windows_(N).txt`): `===== LEVEL why N-xx` blocks with `## TEST FAIL|SKIP|HANG` and the test's own
complaints; one block `===== notice pass N on CPU` with the names that passed; `these used to pass` = a pinned test broke
(the job is red). All passing names of a round, and what changed between two rounds:

```
cat .harness/ltp-NAME/windows* | awk '/^===== notice pass/{p=1;next} /^=====/{p=0} p' | tr ' ' '\n' | grep -v '^$' | sort > .harness/ltp-NAME/pass.txt
comm -3 .harness/ltp/pass.txt .harness/ltp-NAME/pass.txt
```

A test that changes between two rounds on the same code is a real finding, not noise: this is how F96 and F97 were found.
gVisor results are packed: `bash scripts/ci/gvisor.sh unpack DIR > DIR/results.tsv` makes a table of them.

**In a cloud session** `gh api` has a login. Logs of a finished job: `gh api repos/arnavjade/linux-docker-for-windows/actions/jobs/JOB/logs` (ids: `.../actions/runs/RUN/jobs`).
Artifacts cannot be downloaded there (another host).

**Full logs** elsewhere need a login: the user can open https://github.com/ArnavJade/Linux-Docker-for-Windows/actions, choose the run and
the job, and paste the part you name, or download the artifact `winlinux-results-N` (one log per failed test). Ask for that only
if the annotations do not hold the reason. Never ask for a token or a password.

**The workflows**

| Workflow | Runs on | Does |
|---|---|---|
| `gate` | push that touches `crates/`, fixtures or `init.ps1`, to `main` or `claude/**` | `init.ps1 -Stage 6` on Windows with `GATE_KEEP_GOING=1` (all failures in one run); who opened lsass.exe (Windows' audit log: must not be us); Defender on our exes; `scripts/ci/bench.sh` against an older exe; `gate-watch.ps1` ends a step after 7 min and writes what hung |
| `linux-reference` | push that changes fixtures | all fixtures on real Linux (Docker), about 2 min |
| `arm64-reference` | push that changes fixtures | the arm64 fixtures on a real arm64 Linux |
| `conformance` | push that touches `crates/`, `tests/conformance/` or itself; not on `wip/**` | LTP on Linux (cached), then in winlinux on 10 runners, about 12 min. A pinned test that fails runs once more, alone; the warning `passed only when run again` names those |
| `probe` | push that changes `scripts/ci/probe.sh`, on `claude/**` | builds, fetches the exe of `56a00f7` and runs that script on Windows: for single questions (write them there); lines with `##` are in the annotation; 10 to 20 min |
| `containerd` | push to `main`, `claude/**`, `wip/containerd` | `scripts/ci/containerd-test.sh` with two versions of containerd, about 5 min |
| `gvisor` | push to `wip/gvisor`, or by hand | gVisor's syscall tests, 1 to 3 hours |
| `sweep` | only with `[sweep: NAMES]` in the message of the last commit, or by hand; 1 to 20 names | these tests of `scripts/ci/sweep.sh` on one Windows runner; gate, LTP and containerd stay off. Linux is not asked again: `tests/truth/images/linux.tsv` |

**To look at a few failed steps only**, end the commit message with `[gate: s3-inet|s5-.*-tests]` (a regex of step names): the gate then builds, pulls and runs only those (about 15 instead of 45 minutes), and LTP's ten runners stay off.
The next push without it runs everything.

A new push to the same branch cancels the LTP run in progress: wait for the results before you push again.

### old §11. State of the branches (session 15)

| Branch | State |
|---|---|
| `main` | everything up to session 17 (`2a3129f`, pull request 2, full run green). Before that everything up to the end of session 15: The user merged `9519b1c` with pull request 1; the rest was merged after the full runs of `078bf66`, `373b72f` and `3659f6e` were green |
| `s12` | sessions 12 and 13, is in `main` |
| `s14` | all of session 14 (`56a00f7`). Its gate was last green at `4dc2ea2`; the merges after it (arm64 JIT, dockerd, vDSO, spares) were not checked as a whole |
| `claude/lucid-bell-7ehvpe` | session 17: all of `claude/zen-davinci-rcfw8h` and the corrected step `s3-postgres`. All of it is in `main` |
| `claude/zen-davinci-rcfw8h` | session 16: `main`, the last 11 commits of session 15, the pipeline; all of it is in `claude/lucid-bell-7ehvpe` |
| `claude/cool-ritchie-6u3351` | session 15; all of it is in `claude/zen-davinci-rcfw8h`, all up to `3659f6e` in `main` |

**Rules from the merges.** Remove fds with `FdTable::take`/`close`, never `fds[i] = None`. `truncate(p, f, len)` is the one way to
change a file's size. `mmap` and friends are in `memory.rs`, read/write/sync/fallocate in `files.rs`, pipes in `ring.rs`. Two builds with
different layouts of the shared sections must not run in one container.

**gVisor's failures** by group (round 3, `6de103a`): ports that are bound twice (SO_REUSEPORT, IPv4 next to IPv6), POSIX ACLs on tmpfs, `/proc`, ptrace and seccomp per thread,
keys, packet sockets, multicast, tty jobs, aio's ring. ACLs and IP_RECVERR were built after that round (D163, D180).

**Work left by group**: LTP (15 left): setns/clone of namespaces, ptrace08 to 10, epoll01, inotify09 and timerfd_settime02 (hang; the last is a race test, not looked at yet), fork14 and fcntl14 (slow), futex_cmp_requeue01, kcmp03, prctl10, name_to_handle_at03, connect02; clocks of other processes; Shared_Dirty in smaps; SIGBUS beyond the end
of a private file mapping. Sockets: see REMAINING [10].

### Session 18 (2026-12-25/26): steps of docs/PIPELINE.md §5

* **D187** Step 1. Files lie where §4 of the pipeline wants them. Rust is pinned to 1.101.0 in `rust-toolchain.toml` alone: `rustup toolchain install` without a name reads it on Windows, `cross.sh` and the
  Linux workflows take the number out of it. Proof that nothing else changed: the four exes built before and after differ in 2 or 3 bytes, which are the time stamps; two builds of one tree differ in the same bytes.
  A sweep keeps the data of its images in `.harness/tmp/sweep/NAME` now (before: `.harness/sweep`, where a report lay in git as well).
* `HANDOFF.md` went from 344 to under 120 lines; the sections that were cut are above, word for word.
* **D188** Step 2. `scripts/ci/truth.py` and `tests/truth/{fixtures,fixtures-arm64,ltp}`: a result has a key, the hash of its input, and Linux is asked only when the key is new. The Rust version is part of it
  (std decides which calls are made), kernel and date are not. `calls:` in a result are the system calls it made under strace. LTP's stored results came from the same Dockerfile and script but for comments (the key at `107251f` is the same).
  Its programs stay in GitHub's cache whose name is in `tests/truth/ltp/key`; if GitHub drops it, they are built again and the tests do not run on Linux again.
* **F171** `conform profile` (gate step `s3-seccomp-profile`) had never run on Linux, and fails there: with Docker 29.10.2 `socketpair(AF_INET)` under Docker's own seccomp profile gets as far as the kernel (EOPNOTSUPP),
  we said EPERM. Our profile was written after the main branch of moby/profiles, which is ahead of the releases (`socketpair` only for AF_UNIX and TIPC). Seen on GitHub's runner and in a cloud container; the recording
  of the one image that tries other families has no EPERM either. Engine and test follow the release now. If a Docker release brings the new profile, `truth.py record fixtures conform@profile` will fail and say so.
* **D189** Step 3. One workflow, `ci.yml`: one release build, whose exes and fixtures all other jobs download. `plan.py` chooses level and images, `affected.py` the images from the calls in the `Calls:` lines, `status.py` writes
  `tests/status.tsv`. First run at level 1 (51810306148, `8514f33`): 7:49 min, build 4:53, gate 2:36 with 136 steps, 20 images on two runners 2:54, all 20 passed; no Linux job. rustup takes a toolchain name with the host in it
  from `rust-toolchain.toml` only if it is installed already, so `scripts/ci/toolchain.sh` installs it by name.
* **F172** `s3-bridge-exec` failed in that run with an output that looked exactly like the expected one. **Cause (inferred, from sources, not measured):** the three shards of the gate share one console
  (`Start-Process -NoNewWindow`). A `winlinux run` with a console sets its code pages to UTF-8 while it runs (`tty.rs`, `attach`). PowerShell 5.1 asks for the console's input code page once, when it first pipes something to a program
  (.NET Framework: `Console.InputEncoding`), and its `StreamWriter` begins with the byte order mark if that is UTF-8. So `'' | winlinux exec -t` sent EF BB BF, the pty echoed it as Linux would, and the line had a U+FEFF before `/dev/pts/1`.
  The report did not show it, because libiconv drops each U+FEFF when it reads "UTF-16" (`lib/utf16.h`). **Change:** `init.ps1` sets an input encoding without a mark; the report prints `<BOM>` and `<NUL>`.
  If the step fails again, the report says which. **Seen on the way, not fixed:** two `winlinux run` that overlap on one console restore its code page in the wrong order, and UTF-8 stays. Only a console that runs two at once is concerned.
* **D190** Step 4. `engine-syscalls/src` lies in `fs net process memory ipc signal time proc`; `#[path]` in lib.rs keeps the module names flat, so nothing outside changed. lib.rs went from 1,811 lines (with the `#[path]` lines) to 437,
  sys.rs from 4,022 to 374: one `match` with the same 196 arms in the same order, 103 of them call a function. One table keeps the compiler's check for double numbers and the order of guards.
  Checked before Windows: after the pure move `.text` of all four exes had the same hash; for the split each of the 29,837 pieces of code between `;`, `{` and `}` was compared before and after, by a second program than that of the agents who did it.
* **F173** Seen while the code was moved, by reading, not measured, not fixed: `clock_nanosleep(TIMER_ABSTIME)` measures from the monotonic clock for CLOCK_REALTIME_ALARM (8) and CLOCK_TAI (11), so it would sleep for decades, and for
  CLOCK_PROCESS_CPUTIME_ID (2); `select` takes a negative timeval as 0 (Linux: EINVAL) and can overflow with a huge one; `ioctl(FIOCLEX)` takes the fd as 64 bits, all others as 32. In REMAINING [10].
* Run 51813527845 (`f3b406e`, level 1, 9:48 min): gate 136 of 136, images 20 of 20 after the split. `s3-bridge-exec` passed with the change for F172; the failure was seen once in all, so one pass fits the cause but does not prove it.
* Run 51829210698 (`a4668cb`, level 2, started by hand on the branch, 21 min; the user asked for it before the 24 hours were over): all green. LTP 918 pass, 34 skip, 12 fail, 3 hang, the same as `main`; `clock_gettime04`, `epoll_pwait03` and
  `epoll_wait02` passed only when run again alone. 20 of 20 images, 14 of them for the first time on this engine. fork 10.4 ms, program 13.7 ms, fork with 300 MB 99 ms, the old exe beside it 10.3, 13.8 and 100. Nobody but Windows' WmiPrvSE opened lsass.exe. Step 4 is done.

### Batch of 2026-12-25 (evening): F173 repaired, cards F174 to F179

Linux's side is measured in Docker (kernel 6.18) for each; the full cards are in the commit messages. On Windows none had run when this was written.

* **F173, repaired.** Linux: `select` carries microseconds over into seconds and refuses only a negative sum, so `{-1, 1000000}` is 0. `clock_nanosleep` on a CPU clock waits for work, not for time: an idle process sleeps until a signal, with one busy
  thread 50 ms take 51 ms; a thread's own clock is EINVAL. We look again at the clock (`cpu_sleep`), because nothing announces the CPU time of a process.
* **F174** `clone` with an exit signal above 64 (stress-ng's `clone` asks for 0x80) made the parent panic: `actions[128]` of 65, in the thread that waits for the child, with the table locked. Who used the table next died of `PoisonError` with 101.
  Linux takes any byte, sends nothing above 64, and only `__WCLONE` finds such a child. **Inferred:** that this was the panic of run 51735264760; the report had cut its first line. `sweep-report.sh` prints each `panicked at` with its place now.
  **Not done on purpose:** locks that ignore poison. They would turn a visible exit into a silent hang. Better, open: a panic hook that names the place and ends the process at once (a panic in a guest's thread leaves the process waiting today).
* **F175** `vmsplice` from a pipe took the data out before it knew that it could store them. fio's engine `splice` maps its buffer read-only first, takes EFAULT and tries again, and then waited for ever for data that were gone.
  Whether fio's later engines (pvsync2 to ftruncate) pass on Windows is not known: none of them has run there.
* **F176** `stressipc` failed by `msg`, not by `mq` as the log suggested: we had 128 SysV message queues, two instances of the stressor hold up to 1026, and one that gets ENOSPC is "skipped". On Linux with `kernel.msgmni=128` the same line comes. Now 4096 (Linux: 32000);
  a queue commits its 64 KiB when it is made, the section reserves 256 MiB more of the address space of a process that uses SysV IPC.
* **F177** A descriptor of a POSIX queue can be read (80 bytes long by `stat`, one line `QSIZE: NOTIFY: SIGNO: NOTIFY_PID:`) and not be mapped (ENODEV). After a fork the child has a copy of the position; Linux shares it.
* **F178** `TIOCGLCKTRMIOS`, `TIOCSLCKTRMIOS`: a pty has a mask of locked termios bits; `TCSETS*` answers 0 and leaves them as they are.
* **F179** `sched_setattr`: a refusal is EPERM (`setpriority` says EACCES), SCHED_IDLE ignores nice, SCHED_DEADLINE without CAP_SYS_NICE is EPERM here and EINVAL by `sched_setscheduler`. It also changed processes of other users; it asks for the owner now.
* Run 51831967533 (`4c5a4e0`, level 1, 8:09 min): gate green, 18 of 20 images. `fio`, `stressipc` and `stressproc` pass, so their causes were F175, F176, and F174, F178 and F179; couchbase and pulsar passed in their first run. Red: `crac` (F182) and `rspamd` (F180).

### Batch 1 of step 6 (picked 2026-12-25 19:05 UTC): F180 `/proc` titles, F181 panics, F182 crac, F170 linger, F183 tcpdump

* **F180** `/proc/PID/cmdline` and `environ` were the copies made at execve. Linux reads them from the memory of the process, so a title that a program writes over its arguments (setproctitle: nginx, postgres, redis, rspamd) shows, also in `ps` and `pgrep`.
  If the last byte of the arguments is no NUL, Linux goes on up to the next NUL, into the environment. Of another process we showed 432 bytes at most, too few for Java. The process is asked now; one that ends meanwhile is noticed within 50 ms.
* **F181** A panic in the engine ended one thread and left the process waiting for it. The hook in `crash.rs` ends the process with 101 and names the place. Rejected: `panic = "abort"` (dockerd shares the profile, one bad request would end it).
* **F182** `crac` restores its threads and then all of them jump to 0x7cffff61b320, the data of libc. **Cause:** the restorer maps each library where nothing is, and moves it into its place with `mremap(MAYMOVE|FIXED)`. We change code when it is mapped, and `remap` copies the bytes:
  the relative jumps to our stubs then lead nowhere. Proof: a unit test with that image's libc and `remap` gives exactly this address. On Linux `setarch -R` forces the same way, and it works. Change: code that is mapped where nothing was is changed at its first run (as in static programs), and a signal
  return into code that has not run yet has it changed first. It decides when code is rewritten: a batch of its own.
* **F170**, card. As described, but none of the 177 recorded images sets TCP_LINGER2 below 60 s. `last_handle()` (one handle left to the object) already says whether somebody else has the socket. Found with it, by reading: the row of a listener goes from /proc/net/tcp when the process that made it
  has ended (daemons); `shutdown` of a shared listener resets connections that were accepted later; a unix socket with unread data that one of two holders closes looks reset to the other side.
  **Open, not in the batch:** `shutdown` by one holder does not reach the others; SO_REUSEPORT is forgotten in the child; **F184** the rest of a unix stream message that was read in part lies in the reader's process and is not passed to a fork child, which would lose it (fork: alone in a batch).
* **F183** `tcpdump`: no AF_PACKET. No driver sees our frames, since our sockets are those of Windows, so they are built from the calls of the container's own sockets, and only while a capture is open. That shows no retransmission, no window, no traffic of others.
  libpcap goes back to TPACKET_V2 if V3 is refused (measured on Linux with strace's fault injection), so only V2 is built. One recorded image needs it, and no test of LTP that we lack.
* Run 51837529222 (`61cefae`, level 1, all of the batch but crac): 19 of 20 images. `rspamd` and `tcpdump` pass, and in their first run ever `hitch`, `kapacitor`, `powerdns`, `spiped` and `yugabyte`. `s3-packet-fixture` is green. Two reds:
  * `s3-net-fixture`: SO_LINGER {1, 0}, one of the two checks that nobody could predict. closesocket() resets although a fork child holds the socket. We set the option on the last handle only now (`Sock::leave`).
  * `freeradius`, first run: 60 s were not enough. Its 600 logins start 600 shells; about 340 had run. F185, whether slow or stuck: run 51838841795 with 200 s.
* Run 51838841795 (`c9cefa4`, `s3-net-` and freeradius): both `net` steps green, so SO_LINGER is right with two holders, by fork and by SCM_RIGHTS. `freeradius` ended in 102 s and was wrong: each login "from unknown client 172.30.0.1", which is the host, not 127.0.0.1.
* **Run 51839873782 (`60baf95`, level 1, with F182): gate green, 20 of 20 images, `crac` for the first time.** Also `valgrind`, `qemuuser`, `gdb`, `mssql`, `wine`, `caddy` and `etcd`, which come nearest to the code that F182 changed.

### F185: a datagram inside a container came from the host (`freeradius`, 2026-12-25)

* **Seen:** 0 of 600 logins, "unknown client 172.30.0.1" (run 51838841795). Not slow, as the first card supposed: slow and wrong. Alone it takes 88 to 102 s for 600 shells, so its limit in `sweep.sh` stays at 200 s; that number is ours, not Linux's.
* **Linux:** a datagram from a socket on 0.0.0.0 carries the address of the interface it leaves by; `radclient` binds 0.0.0.0:0 and gets 127.0.0.1 or the container's address (the calls were traced here, the sender is asserted by the fixture `net`).
* **Cause 1:** such a socket is on Windows' 0.0.0.0, and we name the sender with IN_PKTINFO. Windows refused that (10022) for each datagram in run 51840805863, and we fell back to a plain send without a word, whose sender is 127.0.0.1, which stands for the host.
  Probe 51842115731, a plain Rust program without our engine: on a fresh runner every 127.x but 127.0.0.1 is refused, 42 of 42 (10022 with interface 0, 10049 with interface 1), whatever the options of the socket; a socket bound to the address may send.
  About 90 s later, after `freeradius` had passed, the same program got 0 refusals. **Why it changes is not known**: time, or something that ran in between. quinn (issue 2957) and Sunshine (issue 5443) report the same error, on LAN addresses, also without a cause.
* **Cause 2**, found by reading: the first datagram of a socket without bind() came from the host on every machine, since `on_wildcard` looked at a name that Windows gives only with that datagram.
* **Change:** if Windows refuses, the socket moves to the container's address with its port (as connect() did already), and back before it sends to the outside, where nothing goes from 127.x. Without a name it is bound first. Whoever sleeps in poll or epoll is woken to look at the new socket.
  Rejected: always bind to the container's address (nothing goes outside then); a second socket for each (two queues, two ports). **Limits:** datagrams that are unread at the move are lost; a fork child that shares the socket keeps the old one.
* **Who else:** each program that talks UDP inside its container or to a neighbour: DNS servers, statsd, syslog, RADIUS, gossip (consul, elixir).
* **Tests:** `net` sends without bind() to the inside, the outside and the inside again, while another thread waits for the answer; `s3-net-bridge-refused` runs it with `WINLINUX_NO_PKTINFO=1`, as if Windows refused, so that it does not depend on the state of the machine.
* **Run 51843513147 (`5cbe4d9`, level 1, 2026-12-25): gate green with `s3-net-bridge-refused`, 20 of 20 images, `freeradius` for the first time (89 s).** Whether Windows refused on that machine is not known, since the engine no longer says so.

**Batch 1 of step 6 is done but for the merge:** F170, F180, F181, F182, F183, and F185 on top, are fixed and green at level 1 on `claude/gracious-cray-cde6gv`. Engine code goes into `main` after a full run, and the next one is due from 2026-12-26 18:27 UTC.

### All documents compared with the code (2026-12-25)

`ARCHITECTURE.md` now names every module but the parts of `a64/` (23 were missing). `REMAINING.md` had containerd as unproven, IP_RECVERR as open and LTP as impossible to build; `containerd.md` named a workflow that is gone.
Found by it: the arm64 fixtures never run on our engine (`REMAINING.md` §8), and the 35 images marked FAIL are all from the push `7b0abb8`, so batch 2 begins with running them again.

### Full run of batch 1 (2026-12-25 20:51 UTC, by hand; the user asked for it before the 24 hours were over)

* Run 51846261159 (`c779441`, level 2, 19 min). Green: LTP 919 of 967 (nothing lost; `timerfd_settime02` passed instead of hanging, a race test, so not pinned; `epoll_pwait03` passed when run again), containerd 2.0.7 and 2.4.3,
  dockerd, 20 images of the core set, Defender without a finding, and 158 steps of the gate. Red: `unit-tests`.
* **F186** `run_fixtures.rs` ran seven guest programs in one host process. The engine is bound to the first for good (`inotify::bind`), and since F180 `/proc/self/cmdline` asks the bound process: ENOENT in `sys_basic`. In a container each guest process has its own host process,
  so no image is concerned (`s3-procs-fixture` reads its cmdline). Now the test starts itself for each fixture, and runs all of them also after one that fails. The engine is unchanged between `c779441` and `c829b60`; run 51848816310: `unit-tests` green.
* Why it came so late: level 1 leaves out `unit-tests`, and under Wine this test always fails. Written into PIPELINE §6.

### Batch 2 of step 6 (picked 2026-12-26 06:00 UTC): F169, F184, F188, the arm64 fixtures, the 35 images of `7b0abb8`

Batch 1 went into `main` as `87ea9a2` with the user's consent. Batch 2:

* **The 35 images** marked FAIL since `7b0abb8`, at `87ea9a2`: runs 51905974689 (20) and 51906721490 (15), **35 of 35 pass**. No image test has a FAIL as its last result now. No cause to fix there.
* **Measured before anything was changed:** probe 51907420647 ran the new checks on the engine of `main` (taken from an earlier run, 5 minutes in all). `forksig`: 34 to 54 of 400 children lose a signal that is ignored by default, 9 to 14 of 80 are ended by one they block;
  `net`: the rest of a message and the port of a shared listener fail 2 of 2. SHUT_WR by a child reaches the parent (Winsock does it), so nothing to do there.
* **F169** As its card of 2026-12-25 said, and wider: a blocked signal that is set to SIG_IGN was dropped too, and every signal without a handler ended the child, real-time ones too. The window is all of `Process::run` before `guest_loop`; 8 to 18 % of children that get a signal at once hit it.
  Change: `announce_main` enters the main thread before the mailbox is served.
* **F184** Wider than noted: MSG_PEEK took the whole message from the other holders as well, for datagrams too, and SCM_RIGHTS loses the rest as fork does. Copying the rest at the fork is wrong: both would read it.
* **F188** Its first card (by reading) was half right: the named mutex that says "this port may be shared" was only held by the process that called bind(). A first change let the child open the name again; its check still failed on Windows, 3 of 3 (probe 51909392475, F188 alone; haproxy, nginxupgrade, envoy, unbound,
  bind9 and squid passed and never ask). The rest of the cause: `fork()` returns once the snapshot is in the pipe, and the child opens names milliseconds later. The bridge's port registration had the same gap: a daemon that binds, forks and ends its parent was not reachable for that time, and a listener on 127.0.0.1 was registered
  for all addresses afterwards, so open to other containers. Both go as handles now. Rule: what a child must hold from the start is handed over by handle, never by name.
  (Run 51910498698 said nothing about the gate: a `]` in its `[gate: ...]` ended the tag. plan.py refuses such a pattern now.)
  Review found that the first version of F184 let a waiter spin: EPOLLIN already reported (EPOLLET), EPOLLRDHUP still wanted (Go and tokio register both), data unread. `epoll` measures the CPU time of that now.
* **arm64:** the 16 fixtures and x86-64 `arch` are green on their first run on Windows (51908104629, `7ebdd16`, with F169: gate green, `forksig` 0 bad).
* **`tini` in that run: "zombies 1".** Not F169. Its check counted zombies at one moment, while three loops end a `sleep 0.1` all the time. Linux shows one in 2 of 120 looks; on Windows (probe 51909023927, 36 runs each) the engine of `main` had 14 runs with one, the one with F169 9, and none stayed for more than two
  looks 30 ms apart. The check asks now for a process that is a zombie in two looks 0.3 s apart; a parent that never waits still gives 1.
* **Not built:** what one holder of a socket does with SHUT_RD, with shutdown() of a listener, SO_LINGER, timeouts or O_NONBLOCK does not reach the other holders (Linux keeps it on the socket; confirmed there). No recorded image and no program we know of needs it. Unix connections do share their shutdown.
* **F187** (found by reading, **open**) A child that got a signal while it started is shown as R in `/proc/PID/stat` when it sleeps, until its next signal: the listener empties the mailbox before `proctab::register`, `posts()` answers 0 and `taken` never reaches `posted`. Change: `sigbox::listen` after `register`;
  first look at who waits for the mailbox meanwhile (`procask`, ptrace attach, the shim). Check: fork, signal at once with a handler, the parent waits for S.
* `accept` on a unix socket does not set `st.peer`, so `getpeername` may miss the name of a client that is bound (by reading only).
* **Batch 2, results** (tested at `f82f431`): gate with `unit-tests`, 137 of 137 steps (run 51911210191); 20 images with F184 (51909392454), 10 daemons with F188 (51910498698, whose gate did not run), tini and 7 more (51912843741): 38 images, all pass. Level 0: 143 unit tests under Wine, clippy, fmt, Linux truth.
  In that gate the steps that fork took up to 5 times as long. Not the fixes: probe 51912793788 ran the engines of `main`, F169 and the whole batch by turns on one machine: 300 forks in a shell 2.39, 2.38 and 2.37 s (median of 5), `unix`, `procs` and `children` the same too. `unit-tests` beside them or a slow machine; a gate of the day before had such times without `unit-tests`.
  Not verified: LTP, containerd and dockerd with this batch; they are in the full run.

### Batch 3 of step 6 (2026-12-26): what was decided and found while it was built

* **D191 The engine runs in the cloud container**, under Wine 9 with a patch of ours (`scripts/dev/wine.sh`, `wine-fs.patch`): an x86-64 guest sets FS, and so does Wine's Linux side; Wine switches between them for 32-bit programs only. Now for all. x86-64 and arm64 guests, about 45 s to set up.
  `truth.py engine NAME` compares a fixture with Linux's record. It finds faults of our logic in seconds; it proves nothing about Windows (no sandbox, no private namespaces, Winsock is Wine's).
* **D192 `docs/PROBLEMS.md`** holds the list of open problems and their cards. Reason: the failures under Wine were first hunted with debug prints, one by one; the user stopped that. List all, card each, choose the solutions together, then build side by side.
* **F189** `fwait` (9B) counted as evidence that bytes are data, so a `syscall` near one was not patched: 652 of 9072 calls in Plex. It is ordinary code before x87 instructions. Now 0 missed in Plex, .NET SDK 8 and Debian 12; nothing new is taken for a call in 154 MB of .NET DLLs.
* **F190** Our Wine patch was wrong and looked like three faults of the engine (lost signals, a child that hangs in read(), hangs of `arch` and `sigstress`): it asked for Wine's TEB while FS was the guest's, and Wine ended the thread. Lesson: a tool of our own is the first suspect.
* **F191** Wine leaves an auto-reset waitable timer signalled when it is set again, Windows does not (Microsoft, Waitable Timer Objects). A wait then ends at once. Our code is right.
* The first cards for unix datagrams were merged before their fixture had run in the engine; it then showed four faults of the same file (P7). Rule: merge after the test has passed in the engine.
* **F192** In a file without section headers no function is known, and a `syscall` right behind the headers was not patched (P19): hand-made programs only; UPX and stripped programs ran before, too. `functions.rs` follows such a file from `e_entry` now. Found because the engine runs under Wine: there the raw call
  reached Linux and ended one thread, so the parent waited for ever. On Windows it would have reached the NT kernel.
* **D193** The user asked on 2026-12-26 for batch 3 in `main` before its run on Windows ("Merge all changes to the main branch once the agent finished the patches. Then, start the test."). Merged with `[skip ci]`, so that the merge itself starts no full run. The last state that a full run has passed is `87ea9a2`.
* **D194** io_uring (`fs/uring.rs`) carries out each entry with the engine's own system call; the rings are a section. Docker's default profile refuses it, so only containers with another profile see it. Limits: head of the file.
* **F193** (P9, F187) The mailbox was read before the process had its row in the table, so the count of signals seen never caught up. The mailbox opens first, its listener starts after the row.
* A lost half hour: an agent hunted a hang (P19) that another branch had fixed already. Rule: a merged fix is told to each agent whose tests it touches, and they merge it.
* **Batch 3, first run on Windows** (51971465259, `e54a845`): gate ALL GREEN; gradle, gorace, ravendb, sshd, erldist, firefox, vsftpd, iggy, filebeat pass; suricata fails (P21); ten images without a result (P22).
* **D195** New images are run in the engine under Wine before they go to Windows: `suricata`'s fault showed there in 12 seconds, and `openvino`'s test proved wrong. What fails there and not on Windows is a gap of Wine (P15).
* **D196** `scripts/ci/sweep-watch.sh` runs the sweep: it writes to a file and never waits for a process that does not end.
* **Batch 3, second run** (51980904449, `1181442`): gate ALL GREEN, 20 of 20 images: 14 of them had failed or had no result in the first run, or were new.
* **D197** (P1) A task (clone with CLONE_VM, CLONE_FS and CLONE_FILES, without CLONE_THREAD, CLONE_VFORK, CLONE_PARENT) is a second `Process` in the Windows process of its parent (`process/task.rs`). Its pid comes from `new_tid`, which tells it from a Windows process (`proctab::is_task`);
  its row, mailbox and signals are its own, memory, files, directories, umask and private futexes are the same `Arc`. Its threads know by `task::be` for whom they act, so `my_slot` and `inotify::process` needed no change at their callers. Its end is an event.
  Refused with EAGAIN in a task: execve, threads, a task of its own. Its parent's end or execve ends it; on Linux it goes on. Not chosen: private memory as sections in two processes.
  On the way: the mailbox of a task must be gone before its end is told, else kill(pid, 0) after the wait still finds it.
