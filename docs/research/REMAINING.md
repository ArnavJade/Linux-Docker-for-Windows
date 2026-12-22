# Research for the remaining work

For agents. Read only the section of your task; numbers match the `[n]` in `HANDOFF.md` §7.

Cropped from `Native Linux Containers on Windows.md` ("the original", unchanged, still the full
source) to what is not built yet, with the corrections we learned while building. Longer designs are
in the notes per area next to this file; each section names the part to read. Those notes were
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

## 2. Event-driven waiting (A1, B16, B5)

Read: `A-io-ipc.md` "Shared building blocks" and "A1" (complete design, about 550 lines of code);
`B-process-signals.md` "B16" and "B5". Code: `sys.rs::wait_ready`, `events.rs`, `net.rs` (`poll_now`,
`wait_set_*`), `futex.rs`, `pipe.rs`, `sigbox.rs`, `timer.rs`, `pty.rs`, `inotify.rs`.

Now: readiness is computed in a loop with 1 to 10 ms sleeps (WSAPoll shortens it for sockets, F17);
signals are noticed in slices of 2 to 50 ms; futexes shared between processes are polled every 2 ms.

Facts:
- `\Device\Afd` with `IOCTL_AFD_POLL` (0x00012024) polls only Winsock sockets and has no edge-triggered
  mode (orig). One request can carry many sockets and completes when any is ready; it reports once, so
  issue it again after each wake. Use the base handle (`SIO_BASE_HANDLE`).
- Edge triggering as in mio: deliver once, arm again only after a guest call got EAGAIN (orig). We already
  emulate it this way (D34): keep it.
- Pipes: a zero-byte overlapped `ReadFile` stays pending until data or end of file. A pending read makes
  the writer's `WriteQuotaAvailable` drop to 0 for its size (ours, F35): check that a zero-byte read does
  not.
- Removing a socket: drop its interests before `closesocket`, or a stale entry reports for a reused handle
  (orig; litebox issue 1443 is this bug).
- NT functions come from `GetProcAddress(ntdll)`, not from raw-dylib.
- Opening the AFD helper handle under the restricted token was not tried. Try it first.

Plan:
1. `waiter.rs`: one event per waiting thread, plus one signal event per process. Register, check, then
   `WaitForMultipleObjects`, unregister. The check after registering is what prevents lost wake-ups.
2. All sockets of a wait in one AFD request with an event; a zero-byte read per pipe; eventfd, timerfd,
   unix sockets and signals set the thread's event. Kinds without a source keep today's 5 ms slice.
   At most 64 handles per wait.
3. Use the same events for futex, pipe, wait4 and sigtimedwait (B5).
4. B16: a shared table keyed by (section id, offset) with a named event per waiter; about 400 lines.

Exit: fixture `epoll-idle`: 2000 idle sockets for 3 s cost under 20 ms CPU, wake-up under 1 ms.
`sem_post`/`sem_wait` between two processes: well under 2 ms.

Goes with it: A2 (eventfd and timerfd shared across fork: counter in a section, waitable timer handle
duplicated), A3 (epoll sent over SCM_RIGHTS is empty). Real programs rarely need them.

## 3. Isolation between bridge networks (A16 rest)

Code: `engine-syscalls/src/{bridge,ports,net}.rs`, `docker-api/src/{netvol,dns}.rs`. Background: D102,
D105, D107, D118.

A container has one address; 172.B.C.D is 127.B.C.D on Windows, so any container reaches any other one,
also its services on 127.0.0.1. Docker drops traffic between networks, and gives a container one address
in each network it joined.

- (idea) The container gets the list of the /16 ranges of its networks (the broker's
  `settings` are fixed at the start, `docker network connect` later needs more). `connect`/`sendto` to a container address outside them: ETIMEDOUT
  or EHOSTUNREACH; `accept`/`recvfrom` drops peers from outside.
- (idea) One address per network needs a list of own addresses in `bridge.rs`; `bind(0.0.0.0)` then has to
  listen on each.
- This check runs in our own code: it isolates honest programs, not hostile ones. Say so in
  `docs/S5-docker-api.md`.

Exit: compose file with two networks and three services: the shared service reaches both, the others do
not reach each other, names resolve only inside a network.

## 4. Fork and exec cost (B1, D8)

Read: `B-process-signals.md` "B1 / D8" (options, risks, staged design).

Measured (ours, D91, D109): Windows needs about 106 ms to start the 9 MB executable, mounting 17 ms, exec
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

Baseline for progress: 10 `dpkg` calls in bash 0.67 s, 15 commands in sh 0.58 s.

## 5. Conformance runs (S6-03)

Purpose: find wrong behaviour that images do not show. The CI already compares our fixtures with real
Linux; the `linux-reference` artifact holds their strace logs.

- **gVisor** `test/syscalls/linux`, the standalone `*_native` binaries: stat, mmap, epoll, futex, socket,
  unix_domain_socket, pty, sigaction, fork, exec, pipe, eventfd, timerfd (orig).
- **LTP** syscall tests with `kirk --fail-on-regression` and a pinned list of passing tests (orig).
- Leave out: mount, io_uring, quota, init_module, and tests that call `kill(-1)` (orig).
- Neither can be built here (no C compiler, Bazel for gVisor). Build static x86-64 binaries in GitHub
  Actions, run them there too for the reference result, and upload them as an artifact; or find an image
  that already has them. Downloading to this machine needs the user's OK.
- Run with `--host-elf`, one result per test case, list of expected passes in the repository, the gate
  fails when one of them stops passing.
- Our finding (F78): real Linux itself fails some tests in a container (root, no privileges). Expect only
  what passes in Docker on the CI machine.

Exit: pinned lists for both, no regression, a step in `init.ps1 -Stage 6`.

## 6. containerd shim and snapshotter (S5-04)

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

## 7. Translating backend, DBT (S6-01)

For code the rewriter cannot see: `0F 05` written into a page that is already writable and executable,
and data in `.text`. Behind the `CpuBackend` trait (`backend.rs`), selected with `--backend=dbt`.

- Translate basic blocks on demand with iced-x86 into a code cache; replace `syscall`, indirect branches
  and, if useful, `fs:` accesses (orig).
- Dispatch through a table without locks (model: blink's `GetJitHook`, box64's fast path). Dispatch is
  where such translators lose their time (orig, box64 issue 3577).
- Self-modifying code: make translated guest pages read-only. On a write fault raise
  `code_cache_generation`, unlink every direct jump into stale blocks, allow the write, translate again at
  the next entry. A forgotten link jumps into freed code (orig).
- `RtlInstallFunctionTableCallback` for the cache, so that debuggers can unwind (orig).
- It would also remove B4 (faults on the guest stack) for the code it runs, since it controls the stack.
- Windows has nothing like Linux's syscall user dispatch: an unpatched `syscall` enters the NT kernel with
  a Linux number.

Exit: a program that writes raw `0F 05` into a writable and executable page, without mprotect, passes.

## 8. linux/arm64 images (S6-02)

- Pull with `--platform linux/arm64`; an interpreter or JIT behind `CpuBackend`; `SVC #0` with the
  `asm-generic` syscall numbers, mapped to our dispatch by name. Struct layouts differ too (`stat`,
  `epoll_event` is not packed, signal frame) (partly ours, not in the original).
- Engines, both pure Rust: `icicle-emu` with `icicle-jit` (MIT/Apache, from git, crates lack the licence
  field) or `rsemu` from `nixvm` (MIT) (orig).
- `nixvm` as a whole is no option: it targets KVM, HVF and wasm, not Windows (orig).

Exit: `winlinux run --platform linux/arm64 alpine:3.20 uname -m` prints `aarch64`.

## 9. Memory and CPU correctness

Read: `D-memory-cpu.md`, the part named in each line.

**D1, shared mappings at 4 KiB (2.1).** Missing: `MAP_SHARED|MAP_FIXED` (now a private copy), growing a
shared mapping with mremap (ENOMEM), shrinking a mapped file (EIO). Placeholders solve the first two:
- `VirtualAlloc2(MEM_RESERVE|MEM_RESERVE_PLACEHOLDER)`; cut out the exact range with
  `VirtualFree(addr, len, MEM_RELEASE|MEM_PRESERVE_PLACEHOLDER)`; fill it with
  `VirtualAlloc2(..., MEM_REPLACE_PLACEHOLDER)` or `MapViewOfFile3(..., MEM_REPLACE_PLACEHOLDER)`. Join
  free ones with `MEM_COALESCE_PLACEHOLDERS`.
- In this mode address and file offset need only 4 KiB alignment, if address and size match the placeholder
  exactly and `MEM_ADDRESS_REQUIREMENTS` is all zero (orig). `ERROR_INVALID_PARAMETER` = they do not match.
- Get the functions from `KernelBase.dll` with `GetProcAddress`; `Kernel32.dll` lacks `MapViewOfFile3`
  (orig).
- Do not convert the arena: add a second zone for shared mappings and large PROT_NONE reservations. Run
  experiments S1 and S2 of the note first. `fork.rs` and `mem::reserve_early` must know the new zone.
- Also there: file mappings as copy-on-write views (2.6), commit on demand (2.7), MAP_32BIT and address
  hints (2.8).

**C10, memfd seals.** Accepted, not enforced. The original proposes pagefile-backed sections for memfd;
ours is an unlinked file in `/dev/shm`, so seals can be a flag in the shared inode state, checked in
write, ftruncate, fallocate and mmap (`C-filesystem.md` "C10").

**D3, decoding (2.2).** The rewriter decodes linearly, only over executable sections (D98), which already
broke a library once (F67). Better: start from known function starts (`.eh_frame_hdr`, Go's `pclntab`,
symbols, relocations) and follow the code; patch only what was reached. `plan.rs` caches the result; its key
contains the source, so old plans expire by themselves.

**B4, faults on the guest stack (2.3).** Windows writes 2 to 5 KiB below RSP for every exception before we
see it (F27). It cannot be moved: make faults rarer (larger patch windows instead of `ud2`), keep spare
committed space below stacks we create, take no lock in the handler. The complete fix is [7].

**D6, vDSO (2.11).** An ELF image with `__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`,
`__vdso_getcpu`, version `LINUX_2.6`, announced by `AT_SYSINFO_EHDR` (orig). Go needs `DT_VERDEF`. Clock from
the TSC with values in a page the host updates, or simply a syscall. Speed only: measure first whether
clock calls matter.

**B14, `fs:` stubs (`B-process-signals.md` "B14").** `mov reg, fs:[0]` can become one `gs:` load, reads into
a free register two instructions.

## 10. Smaller gaps

Fix them when an image or [5] shows the need. "Note" = section of that name in the file of the area.

**I/O and network** (`A-io-ipc.md`)
- A6 FIFO: one writer per reader open at a time; O_RDWR cannot write; FIFOs from image layers give ENXIO.
- A7 ignored socket options: SO_REUSEADDR, SO_REUSEPORT, TCP_CORK, multicast, IP_RECVERR. Winsock gives
  datagrams of a shared port to one socket only, and its SO_REUSEADDR allows stealing a port (orig).
- A8 SIGIO is never sent. A9 netlink: no change notifications, no NEW/DEL, counters 0, lost on fork.
- A10 abstract name with another type gives ECONNREFUSED instead of EPROTOTYPE; no autobind.
- A11 descriptors are lost when they arrive through plain `read()` or their sender has exited.
- A14 Linux AIO and A15 POSIX queues, SysV semaphores and messages: ENOSYS.
- splice drops bytes when the output fails. inotify: no IN_ACCESS; mmap writes, fallocate and changes made
  by Windows are silent. pidfd_getfd gives EPERM.

**Processes, signals** (`B-process-signals.md`)
- B2 exited children vanish from /proc at once (no `Z`). B9 PR_SET_CHILD_SUBREAPER does nothing.
- B6 ITIMER_VIRTUAL/PROF count wall time; SIGEV_THREAD_ID goes to the process.
- B12 ptrace missing (strace, gdb): the note has a staged subset.
- After SIGCONT, nanosleep and poll restart with the full time. si_uid is 0.
- seccomp: filters apply to all threads, no TRACE or USER_NOTIF; Docker's default profile is not applied.
- D7 SysV shared memory: a segment nobody has attached dies with its creator, not with IPC_RMID; shmat
  ignores the address. D2 mprotect over several mappings is not atomic.
- RLIMIT_STACK, MEMLOCK and RSS are only stored. MADV_WIPEONFORK/DONTFORK accepted, not done.

**Files** (`C-filesystem.md`)
- C6 a layer's hard link to a file of a lower layer is skipped (about 80 lines, see note).
- C8 device nodes: EPERM. C11 directory positions are per process after fork; directory fds are
  re-opened by path. C12 fallocate punch-hole and zero-range: EOPNOTSUPP.
- C13 root directory without `./` in the tar shows 1970. C15 /proc, /dev, /sys must exist in the image.
- C16 redb hang between processes (F31), avoided by `gate.rs`: experiment "E1" of the note opens a second
  handle for the locks. Without the gate, lookups of one container would run in parallel.
- C17 linkat with AT_EMPTY_PATH and rename of open files: not checked against Linux.
- sync/syncfs do nothing; behaviour at power loss was never tested (needs real hardware, D64).
- No xattr permission checks, file capabilities or setfsuid. statx btime = mtime, utimensat ignores atime.
- Bind mounts: no symlinks, FIFOs, sockets or exec bit per file.
- `plans/` and leftovers of crashes in `tmp/` are never deleted.

**Terminal, capabilities, registry** (`E-F-tty-containment.md`)
- E2 console: VMIN/VTIME ignored, Ctrl-Z does not send SIGTSTP. B15 extra empty line after Ctrl-C. Both
  end with the pty's line discipline used for the console (note 2.1.5).
- pty: no packet mode, flow control or TOSTOP; no checks for background reads and writes; no SIGHUP when
  the last master is killed.
- F3 capabilities are enforced for files, uid/gid changes, chroot and limits; not CAP_NET_BIND_SERVICE,
  CAP_KILL and others (table in note 2.3.3). No ambient set.
- F5 registry (note 2.4.3): credentials from `%USERPROFILE%\.docker\config.json` (`auths`, `credHelpers`,
  `credsStore`); retry with growing pauses on 429 and 5xx (honour `Retry-After`); resume with
  `Range: bytes=N-`, hash the part again, check the digest at the end; never send the `Authorization`
  header to another host after a redirect.

**dockerd:** list in `docs/S5-docker-api.md`, "Shortcuts".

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
