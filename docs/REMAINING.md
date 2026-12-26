# Research for the remaining work

For agents. Read only the section of your task; numbers match the `[n]` in `HANDOFF.md` §7.

Cropped from `docs/archive/original-design.md` ("the original", unchanged, still the full
source) to what is not built yet, with the corrections we learned while building. Longer designs are
in the notes per area in `docs/archive/research/`; each section names the part to read. Those notes were
written before much of the work was done: check the code before you believe an "open" there.

Marks: **(orig)** claim of the original, not tried here. **(ours)** measured or built here.
**(idea)** proposal, not tried.

## 0. Corrections to the original that apply everywhere

| The original says | Here |
|---|---|
| tokio, hyper, oci-client, zstd, cargo-deny | No C code and no raw-dylib in dependencies (HANDOFF §3). Every new crate below must pass that first; try it in an empty crate before designing around it. |
| AppContainer sandbox | Restricted low-integrity token + supervisor + broker. AppContainer blocks loopback, which the bridge network is made of. |
| `polling` crate for epoll | Call `\Device\Afd` ourselves, see [2]: one waiter at a time and no pipes in `polling`. |
| ConPTY for ptys | Software ptys (`pty.rs`), done. |
| Placeholders for all guest memory | Plain reserved arena works; placeholders only for the shared cases in [9]. |
| A broker process for all shared state | Named sections, mutexes and pipes between the processes; the broker only does what the token cannot. |

**Licences:** never copy from momo5502/sogen or its `umi` (GPL-2.0) or wishstudio/flinux (GPLv3).
microsoft/litebox (MIT) may be studied and reused; jart/blink (ISC) is fine as a source of ideas.

**Out of scope, return a clean error:** kernel modules and eBPF (EPERM/ENOSYS), iptables/netfilter,
privileged Docker-in-Docker, FUSE, kernel overlay mounts, GPU/PCI passthrough, real kernel
namespaces. `rseq` (B13) stays ENOSYS on purpose: Windows cannot abort a critical section on preemption, and
pretending would break tcmalloc.

## 1. Sandbox limits and quotas (S4-03 rest)

**DONE in session 11** (D120 to D123 in the archive). Kept for the reasoning; only the network item is open.

Code: `engine-vfs/src/{sandbox,broker,gc}.rs`, `engine-cpu/src/plan.rs`, `cli-runner/src/supervise.rs`.
Background: D113 to D117, F70 to F73 in the archive.

Today every container has the restricting SIDs "all containers" (`S-1-9-2003791467-1`) and "this
container" (`...-2-<hash of cid>`). Volumes and `plans/` are writable for "all containers".

- **Volumes (idea):** one SID per volume, `S-1-9-2003791467-3-<hash of the volume's name>`; grant the
  directory to it instead of `To::AllWrite`; `token()` adds the SIDs of the volumes the container
  mounts. Volumes of older versions still carry the wide grant: replace it (the store has a marker file,
  `sandbox-acl-1`: bump it). `winlinux exec` must build the same token as `run`. Named objects a volume
  uses (the redb gate) must be openable by all containers that mount it. A read-only mount deserves a
  read grant, if redb can open the volume that way.
- **Plans (idea):** either the supervisor computes plans (needs a broker request with the code hash, and
  then the supervisor decodes hostile code), or one plans directory per image, written only by containers
  of that image. The second is smaller. A wrong plan can then only hurt containers of the same image.
- **Quotas:** the original asks for in-engine limits on tmpfs, pipes, netlink queues and queued RT
  signals, giving ENOSPC or ENOMEM (orig). A limit inside the engine stops honest programs only: the
  guest shares the process. For hostile ones the supervisor must measure the container's directory (it is
  outside the token) and stop the container above a hard limit. Do both: `tmpfs size=` and a disk limit
  as ENOSPC at the write path and in `statfs`, the hard limit in the supervisor. Host tests: a tmpfs of
  1 MiB gives ENOSPC at the right byte; `df` shows the size.
- **Broker:** 64 MiB per request and unlimited threads, in the supervisor, which is outside the job:
  limit both.
- **Not tested:** a junction in a container's own directory that dockerd (`cp`, `commit`) or the
  supervisor's clean-up then follows. Write the test first; open with `FILE_FLAG_OPEN_REPARSE_POINT` where
  it fails.
- **Network:** host loopback and LAN stay reachable. Filters per container need the Windows Filtering
  Platform, administrator rights and a SID per container it can match: leave it, document it.
- Do not enable Arbitrary Code Guard: the rewriter and guest JITs create code.

Exit: `supervise::tests::confined` extended with a foreign volume (denied), a foreign plan (denied) and
the ENOSPC cases.

## 2. Event-driven waiting: DONE (D124 to D126)

Rest, only if a program needs it:
- Looked at every 10 ms: pipes that are full, ptys, inotify, console, more than 61 pipes in one wait.
- Two sections of a container can share a futex key (the offset), and all waiters of a word wake up for one
  release: a lock with hundreds of waiting processes costs more than on Linux.
- A2 (eventfd and timerfd shared across fork: counter in a section, waitable timer handle duplicated),
  A3 (epoll sent over SCM_RIGHTS is empty).

## 3. Isolation between bridge networks: DONE (D127)

Rest, only if a program needs it: one address per network (now one address, repeated); a list of own
addresses in `bridge.rs`, and `bind(0.0.0.0)` listens on each.

## 4. Fork and exec cost (B1, D8)

Read: `B-process-signals.md` "B1 / D8" (options, risks, staged design).

**Session 13 (D139):** large memory is solved (300 MB: 470 -> 124 ms). A small fork + exit + wait takes 28 ms on a loaded machine: 7 to 20 ms
mount the container in the child, 13 ms send and map the snapshot. Next: a faster mount (or a pool of spares), fewer `VirtualProtect` calls.

**Measured again on 2026-12-22:** a new process reaches `main` in 4 to 15 ms (not 106), so fork + exec is
35 ms in bash, 53 ms in Python's subprocess, 32 ms for a bare fork, 455 ms for a fork with 300 MB. 100 times
`/bin/true` 3.6 s, 10 `dpkg` 0.6 s, `apt-get install figlet` 4.8 s. Large memory is now the slow part.

Measured before (ours, D91, D109): Windows needs about 106 ms to start the 9 MB executable, mounting 17 ms, exec
of busybox 40 ms. One warm spare process per forking process hides the start: best case 84 instead of
160 ms per fork + exec. Programs that fork many children at once (Go) still start most of them cold.

- More spares, or a pool per container. A spare counts against `--pids-limit` and inherits the std
  handles of its start.
- `vfork`/`posix_spawn` (`CLONE_VM|CLONE_VFORK`) without a snapshot: the child runs on a pseudo-thread in
  the parent until it calls exec. Large: `Process` must be split into memory and task state.
- Native copy-on-write clone (`RtlCloneUserProcess`): 1 to 5 ms in theory. Undocumented; Windows services
  are partly unavailable in the clone and views must be mapped with `ViewShare`. Now the restricted token
  also forbids child processes, so the broker would have to be involved. One-day experiment first.
- D8: other threads are not stopped during the snapshot, so it can be torn.
- `-m 64m` fails for a shell pipeline: measure the commit of each process here too.

**Tell of an exit early** (not begun; saves the 5 to 8 ms that Windows takes to end a process; only with `stress.sh` on Windows at hand):
1. `exit_now`, after files, robust futexes and locks are let go, calls `proctab::set_exited` and then sets an event of that child.
2. The parent's watcher waits for the event or the process, and takes the status from the table.
3. Before that these must be gone: mutexes of file locks, `winlinux-use-*` events, sockets and ports, pipe ends held by blocked threads, the layer database.
4. `Child::dead`, pidfds and `Tracee::dead` need the same signal; the child must publish its final times for rusage; `--pids-limit` still counts it.
5. A crash or SIGKILL: the process handle, as now. The main risk is a thread blocked in `recv` that keeps a file open.

Done in session 15: a fork child opens the image's layers when it first needs them, a spare while it waits; kinds of spares share the places.

Baseline for progress: 10 `dpkg` calls in bash 0.67 s, 15 commands in sh 0.58 s.

## 5. Conformance runs (S6-03)

**State:** LTP runs in each full run: 919 of the 967 tests that pass on Linux pass, 888 are pinned (`tests/conformance/ltp.txt`). gVisor runs by hand; third round
(`6de103a`): 11,090 cases pass, 7184 are pinned, groups of failures at the end of `docs/archive/HANDOFF-archive.md`. How to read CI results: `HANDOFF.md` §8. What is left: `HANDOFF.md` §7.

Purpose: find wrong behaviour that images do not show. The CI already compares our fixtures with real
Linux, whose answers and calls are in `tests/truth`.

- **gVisor** `test/syscalls/linux`, the standalone `*_native` binaries: stat, mmap, epoll, futex, socket,
  unix_domain_socket, pty, sigaction, fork, exec, pipe, eventfd, timerfd (orig).
- **LTP** syscall tests with `kirk --fail-on-regression` and a pinned list of passing tests (orig).
- Leave out: mount, io_uring, quota, init_module, and tests that call `kill(-1)` (orig).
- Both are built on GitHub: `tests/conformance/*.Dockerfile`, `scripts/ci/conformance.sh`, `scripts/ci/gvisor.sh`.
- Run with `--host-elf`, one result per test case, list of expected passes in the repository, the gate
  fails when one of them stops passing.
- Our finding (F78): real Linux itself fails some tests in a container (root, no privileges). Expect only
  what passes in Docker on the CI machine.

Exit: pinned lists for both, no regression, a step in `init.ps1 -Stage 6`.

## 6. containerd shim and snapshotter (S5-04)

**DONE:** `ctr run` works with the real containerd 2.0.7 and 2.4.3 in each full run. How it is built, and its limits: `docs/containerd.md`. Below: the old plan, kept for the reasoning.

- `containerd-shim-winlinux-v1.exe`: crate `containerd-shim` 0.12 (Task v3 over TTRPC on named pipes),
  with `containerd-shim-protos` 0.12, `ttrpc` 0.10.1, `oci-spec` 0.10.0. Needs containerd 2.0 or newer,
  not 1.7 (orig). containerd 2.3 starts shims with a bootstrap protocol on stdin/stdout, older ones with
  flags: support both (orig).
- `winlinux-snapshotter.exe`: crate `containerd-snapshots` (gRPC), needs `protoc` to build (orig), a
  download that needs the user's OK. Registered in `C:\Program Files\containerd\config.toml` (version 3)
  as `[proxy_plugins.winlinux]` with platforms `linux/amd64` and `windows(10.0.26100)/amd64` (orig).
- OCI hooks in order: createRuntime, createContainer, startContainer, poststart, poststop (orig). The
  original asks to run them; they are Linux host programs, so on Windows an error is more honest.
- The bundle's `config.json` maps to what `runcfg.rs` takes: args, env, cwd, user, mounts, limits.
  Reuse `supervise.rs` for each container, as dockerd does.
- **First check:** do these crates build without C and raw-dylib here? They bring tokio and tonic. If
  not, TTRPC is a small framing over protobuf and could be written by hand for the task service.
- containerd is not installed here, and `Program Files` needs administrator rights: ask the user.

Exit: `ctr run --snapshotter winlinux --runtime io.containerd.winlinux.v1 --rm
docker.io/library/alpine:3.20 test /bin/echo ok` prints `ok`.

## 7. Self-modifying code (S6-01): DONE without a translator (D145)

`engine-cpu/src/mem/jit.rs` searches a page each time it runs after a write. Rest, only if a program needs it: code that builds a `syscall` in a
page that is written and run more than 512 times; a `syscall` that is entered from another page and has its number from somewhere else than
the `mov eax` before it. Programs that compare their own code with their file see our patches. A translator (basic blocks with iced-x86, blink's
`GetJitHook` as the model) would solve all three and is large.

## 8. linux/arm64 images (S6-02): DONE, interpreter and JIT (D146, D153)

Left, by use: speed (native division, FP and SIMD in `a64/jit.rs`; guests that are JITs themselves lose all compiled code at each IC IVAU: drop only what lies on the page);
`--platform` in the containerd shim; ptrace; FP16; about 20 fixtures with x86 numbers; `sigaltstack` refuses only stacks below 2048 bytes (`signal/mod.rs`), arm64's
MINSIGSTKSZ is 5120 (from memory of the kernel's header, not checked, and no fixture asks).

**Compared with Linux by the gate:** each of the 16 fixtures in `tests/truth/fixtures-arm64` is a step `s6-arm64-NAME-fixture` (`init.ps1`, level 1 and 2), and `s3-arch-fixture`
is the x86-64 step of `arch`. The steps are new and have not run on Windows yet: until they are green, do not call arm64 compared with Linux.

## 9. Memory and CPU correctness

Read: `D-memory-cpu.md`, the part named in each line.

**D1 shared mappings at 4 KiB, C10 memfd seals, 2.6 views of large image files, 2.7 commit on demand: DONE** (D132, D151, D152). Left: executable mappings of large
libraries (libjvm, libLLVM, torch) are still copied (`map_file` could use `rewrite::prepare` and `untouched` as `elf.rs` does); Go's 64 MiB arenas and MAP_SHARED
memory are committed at once; SIGBUS beyond the end of a private file mapping.

**D3, decoding (2.2): DONE as far as data goes** (D162): functions of `.eh_frame` count as code, elsewhere the
instructions around a place decide. Left: the sweep between two known functions can start wrong after data and miss
a real system call (none in 9240 files); Go's `pclntab` would give the starts in programs without `.eh_frame`.

**B4, faults on the guest stack: DONE** (D144). Every process with a SIGSEGV or SIGBUS handler with SA_ONSTACK, or a
MAP_GROWSDOWN mapping, is watched (`watch_faults`): Go, Rust programs, CPython's faulthandler; not HotSpot. Costs
4 ms at start and 40 us for each thread made and ended; switches and computation are as before.

**D6, vDSO: DONE** (D158), without `__vdso_getcpu`.

**B14, `fs:` stubs (`B-process-signals.md` "B14").** `mov reg, fs:[0]` can become one `gs:` load, reads into
a free register two instructions.

## 10. Smaller gaps

Fix them when an image or [5] shows the need. "Note" = section of that name in the file of the area.

**I/O and network** (`A-io-ipc.md`)
- UDPLITE: EPROTONOSUPPORT, as Linux without it (7.1 removed it); CPython skips on that, older CPython fails 224 tests.
  Plain UDP underneath would not reach a real UDP-Lite peer.
- Data that was received before a reset is lost (test_ssl test_preauth_data_to_tls_*). Linux keeps it: recv gives the
  data, then ECONNRESET. Winsock drops it when the RST arrives, so the receiver cannot keep it, and the sender cannot
  know whether it was read: to match, every abortive close would have to become a FIN with a "was reset" mark in a
  shared section, and data still on its way to the closed socket would still draw a Windows RST. Not done. Bridge
  network has no IPv6.
- A7 socket options: done; the error queue (D180) knows only that a port is closed. Winsock gives
  datagrams of a shared port to one socket only, and its SO_REUSEADDR allows stealing a port (orig).
- A socket bound to a multicast group also gets unicast to its port, as Winsock cannot bind to a group. TCP_DEFER_ACCEPT does nothing.
  A reset after which data was still unread loses that data (Windows). On `--network bridge`: no multicast, pktinfo on `lo` names eth0.
- A9 netlink: no change notifications, no NEW/DEL, counters 0, lost on fork.
- A11 descriptors are lost when they arrive through plain `read()` or their sender has exited.
- From cards F174 to F179, seen and not built: a process in SCHED_IDLE cannot leave it on Linux without CAP_SYS_NICE, here it can;
  a pty's `c_cflag` always has `CS8|CREAD` on Linux after TCSETS, here it has what was given; `read` of a pipe into a buffer that ends in a hole: Linux says EFAULT and keeps the data, we give a short count.
- From batch 1 (F170, F180 to F183), seen and not built: `docker top` shows the arguments and not the title that a program gave itself (`docker-api/src/extra.rs` reads the process table); on the host's network the listener of a daemon whose parent has ended is not in /proc/net/tcp;
  packet sockets show TCP over IPv4 of this container only, no UDP, no FIN, no SOCK_DGRAM, no TPACKET_V3; code that was changed already and is then moved with mremap does not run (`remap.rs`).
- F185, limits: where Windows refuses the sender's address, a UDP socket moves between 0.0.0.0 and the container's address. Datagrams that are unread then are lost, a fork child
  that shares the socket keeps the old one, and answers from outside that are under way are lost if the socket talks to both sides by turns. Why Windows refuses for a while is not known.
- **F169** (found by reading, not measured): a signal to a process that was just forked can be lost, or end it (`sigbox::listen`; card in the archive).
- One socket, several holders (fork, SCM_RIGHTS). Unix connections share a shutdown, TCP shares SHUT_WR (Winsock's; fixture `net` asks). Not shared: SHUT_RD of TCP, the shutdown of a listener, and what
  one holder sets later (SO_LINGER, timeouts, O_NONBLOCK). No program was found that needs it: of the 87 recorded images with `shutdown`, openldap and sonarqube shut a listener down, seemingly their own.
- F184, limits: a message with descriptors that was looked at with MSG_PEEK stays with the process that looked. Who waits in a read since before the fork sees only the pipe until that read ends.
- inotify: mmap writes, fallocate and changes made
  by Windows are silent.

**Processes, signals** (`B-process-signals.md`)
- MAP_GROWSDOWN grows on a fault of guest code only: a system call buffer below the mapping is EFAULT.
- setitimer(ITIMER_PROF) with many busy threads gives at most about 500 signals a second (Go uses per-thread
  timers, which are right). kcmp: inherited pipes, sockets and directories count as different.
- futex_cmp_requeue01, fork14, fork09 and fcntl14 of LTP need forks below 5 ms. prctl10 needs CR4.TSD.
- O_ASYNC on sockets does not tell of new data on top of unread data.
- An orphan of a vfork can be reported to init before its parent is.
- Robust futexes of a process whose engine crashed stay locked. Root can list /proc/PID/fd, maps and environ of other users without SYS_PTRACE.
- B12 ptrace: done (D142), only on x86-64, without: hardware breakpoints (debug registers; gdb needs `set can-use-hw-watchpoints 0`), PTRACE_O_TRACESECCOMP,
  SYSEMU, per-thread tracers, Yama's PR_SET_PTRACER. PEEK of code shows our patched bytes; a step over `mov eax, N; syscall` is one step.
- seccomp: filters apply to all threads, no TRACE or USER_NOTIF.
- D2 mprotect over several mappings is not atomic.
- RLIMIT_STACK, MEMLOCK and RSS are only stored.

**Files** (`C-filesystem.md`)
- Small files are in the database (D149). Next for speed: fewer commits (rsync makes 6 a file: a chmod that changes nothing could wait for the next one).
- C8 device nodes: made with CAP_MKNOD, only the usual ones (null, zero, tty ...) can be opened. C11 directory positions are per process after fork; directory fds are
  re-opened by path. `/proc/self/fd/N` of a file shares its position.
- C13 root directory without `./` in the tar shows 1970. C15 /proc, /dev, /sys must exist in the image.
- C16 redb hang between processes (F31), avoided by `gate.rs`: experiment "E1" of the note opens a second
  handle for the locks. Without the gate, lookups of one container would run in parallel.
- C17 linkat with AT_EMPTY_PATH and rename of open files: not checked against Linux.
- sync/syncfs do nothing; behaviour at power loss was never tested (needs real hardware, D64).
- No file capabilities. statx btime = mtime. Bind mounts have no xattrs.
- Bind mounts: no symlinks, FIFOs, sockets or exec bit per file.
- Renamed directories are followed by every process (`moves.rs`), but not renames on the host's side of a bind mount, nor more than 32 between two looks.
- `winlinux run TAG`: forks load the image by its tag, so after a new pull of the tag during the run they see other layers. dockerd passes the id.
- `plans/` and leftovers of crashes in `tmp/` are never deleted.

**Terminal, capabilities, registry** (`E-F-tty-containment.md`)
- E2 console: VMIN/VTIME ignored, Ctrl-Z does not send SIGTSTP. B15 extra empty line after Ctrl-C. Both
  end with the pty's line discipline used for the console (note 2.1.5).
- pty: no flow control (TCOOFF), no ONOCR, BOTHER speeds read as 38400.
- F3 capabilities: done but for CAP_NET_ADMIN's calls and a few others (table in note 2.3.3); every port is for everybody, as Docker sets it.
- F5 registry: done (D130). Left: a partial blob is not kept for the next pull; push sends layers of the same registry again.

**dockerd:** list in `docs/docker-api.md`, "Shortcuts".

## Sources

VirtualAlloc2, VirtualFree, MapViewOfFile3: https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/ ·
AFD: https://notgull.net/device-afd/, https://github.com/piscisaureus/wepoll,
https://github.com/tokio-rs/mio/issues/1609 · stale epoll entries:
https://github.com/microsoft/litebox/issues/1443 · containerd: https://crates.io/crates/containerd-shim,
https://www.vitaliy.org/en/post/win-containers-part-1-containerd-without-docker · translators:
https://github.com/jart/blink, https://github.com/ptitSeb/box64/issues/3577 · arm64:
https://github.com/icicle-emu/icicle-emu, https://lib.rs/crates/nixvm/features · LTP on a compatibility layer:
https://tix.netbsd.org/tnf/entry/gsoc2026_testing_compat_linux_2 ·
Asterinas, also run with LTP: https://asterinas.github.io/2025/08/04/announcing-asterinas-0.16.0.html
