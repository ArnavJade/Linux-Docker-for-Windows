# HANDOFF — winlinux (Linux containers on Windows, no VM)

> **Next agent: read this file once, then start at §9.** It holds only what you need to
> continue. Look the rest up when you need it, do not read it in full:
>
> | Need | Where |
> |---|---|
> | How to build what is left (designs, traps, exit gates) | `docs/research/REMAINING.md`, only the section of your task |
> | Why something was built this way: any `D12` / `F34` number here or in a code comment | `grep -n -A25 "\*\*D12\*\*" docs/HANDOFF-archive.md` (findings: `"\*\*F34"`) |
> | dockerd endpoints and limits | `docs/S5-docker-api.md` |
> | Original design document (881 KB, mostly images) | `Native Linux Containers on Windows.md`: use grep, never read it whole |
>
> **Keep this file short.** After a ticket: change §2 and §7 in place, and add the decision (next
> D number) or finding (next F number) and the session log to the END of
> `docs/HANDOFF-archive.md`. Next free numbers: D131, F92.

## 1. Goal

A translation layer that runs unmodified Linux x86-64 Docker containers natively on Windows,
without Hyper-V, WSL2 or any VM: load the ELF into a Windows process, run it on the CPU, translate
its syscalls to Win32/NT, provide the container file system (OCI layers) in user space. Test at all
levels: unit tests, Linux fixtures, the same fixtures on real Linux, real images.

## 2. What is implemented

Tickets S0-01 to S5-03 are done. Status per ticket:
`.harness/feature_list.json`.

| Area | Works |
|---|---|
| Images, storage | pull (digest-checked, gzip/zstd, `docker login` credentials, retry and resume), blob store, redb layers, overlay with whiteouts, volumes, tmpfs, bind mounts, save/load/commit, blob collection (`winlinux prune`) |
| CPU, memory | ELF loader, syscall and `fs:` rewriter with cached plans, 4 KiB VMAs, MAP_SHARED, memfd, SysV shm |
| Processes | fork/exec/wait, clone3, pidfd, threads, futex (incl. PI), signals with async injection, job control, sessions, /proc, rlimits, timers |
| I/O | pipes, FIFOs, poll/select/epoll (incl. EPOLLET), all event-driven, eventfd, timerfd, signalfd, inotify, splice, locks, ptys, console |
| Network | TCP/UDP/IPv6, host and bridge networks (isolated from each other, `--internal`), `-p`, container DNS, NETLINK_ROUTE dumps, AF_UNIX with SCM_RIGHTS |
| Containment | restricted token + supervisor + broker, a SID per container and per volume, disk and tmpfs size limits (ENOSPC, real `df`), job limits with real cgroup files, DAC permissions, capability model, seccomp filters, chroot |
| Docker | `winlinux-dockerd.exe`: the real docker CLI and compose work (run, exec, attach, tty, cp, logs, events, stats, networks, volumes, healthchecks, restart policies, classic build) |

Last checks (session 11): `init.ps1 -Stage 5` ALL GREEN; all 26 fixtures
pass on real Linux (GitHub Actions); 41 images in `scripts/sweep.sh` work.

## 3. Environment and toolchain (not obvious)

- Windows 11 Pro, 8 cores. **No MSVC, Windows SDK, WSL, Docker, gcc or clang.** Rust with
  `stable-x86_64-pc-windows-gnu` (`rust-toolchain.toml`).
- **No dependency with C code** (ring, aws-lc, zstd-sys, anything with `cc`), **none with
  raw-dylib**. Signs of raw-dylib: "error calling dlltool" in the build, or a crash at startup in an
  unknown module. `vendor/windows-link` replaces windows-link for this reason, and `schannel` is
  pinned to `=0.1.27`. Pin an older version or avoid the crate (F4).
- Linux fixtures: `tests/fixtures/*.rs`, built with rust-lld by `scripts/build-fixtures.ps1` into
  `target/fixtures/NAME` and `NAME_nopie`; add new ones to `run_fixtures.rs`.
- Bash tool: put `MSYS_NO_PATHCONV=1` before `winlinux.exe` commands with Linux paths; host paths for
  `-v` as `D:/...`. Its safety check refuses `rm` inside `sh -c` strings: use `unlink`.
- PowerShell 5.1 drops double quotes in arguments of native programs: write gate commands without
  them (F46, F66). Step logs in `.harness/logs/` are UTF-16: `tr -d '\0'` before grep; stderr is not
  in them (F53).
- Data: `%LOCALAPPDATA%\winlinux`, or `WINLINUX_ROOT`. Use a root of your own to test prune/rmi.
- Sophos deletes copies of winlinux.exe that start many processes: do not copy it around (F56).
- The release exe cannot be rebuilt while a winlinux or dockerd process runs (F63). `timeout` in Git
  Bash can leave processes behind (F19): stop only those you started.
- 25 GB of commit in total: heavy images (elastic, wordpress, mongo) alone or with `sweep.sh -j 2`,
  else Windows error 1450 (F62).
- `cargo test -p docker-api` needs `WINLINUX_EXE` = the release exe (F57).

## 4. Rules that new code must follow

- **Sandbox:** the engine runs under a restricted, low-integrity token. Whatever opens a Windows
  object by name, a file outside the store or a system service must work there: create named objects
  with `sandbox::shared()` (between containers, dockerd) or `sandbox::private()` (one container),
  else add a broker request. The token cannot call `CreateProcess`, read `HKCU` or use RPC services
  (F70 to F72).
- Not AppContainer: it blocks loopback, and the bridge network is loopback (172.B.C.D is
  127.B.C.D, D102).
- Every transaction on a writable layer goes through `gate.rs` (D33); one overlay change is one
  transaction (D61).
- Touch guest memory only through `guest.rs` / `cpu::copy_guest` (gives EFAULT, D60, D73).
- `fork` starts a new process and sends it a snapshot: new state per fd or process must be added to
  `encode`/`decode` in `fork.rs`. State shared between processes lives in named `Local\winlinux-*`
  sections; a mutex left by a dead process is normal, carry on.
- Blocking calls sleep in `waiter.rs`: register, check again, sleep; every wake-up may be spurious.
  Whatever makes a file ready must call `f.edge(side)` or `waiters.notify()`, and whatever must end a
  thread's wait sets its `ThreadSig.wake` (D124). Do not hold the `Arc<OpenFile>` of a pipe or socket
  while you sleep: it delays the close.
- A helper thread must not keep an `Arc<Process>` (F24).
- A passing fixture only shows that engine and test agree. Linux is the reference: read the CI
  result after each push (F78).
- Unsafe code in small modules, `// SAFETY:` on each block. Known limits: `// shortcut:` comments
  (`grep -rn "shortcut:" crates` lists them all).

## 5. Where things are

```
engine-abi       errno, flags, structs, syscall names
engine-vfs       store, registry, layer, inode, overlay, gate, pack (save/build), gc, hostfs (-v),
                 sandbox (token, ACLs), broker
engine-cpu       mem (VMAs, arena), elf, cpu (enter/exit guest, VEH), rewrite, plan (cache),
                 backend (CpuBackend trait)
engine-syscalls  lib (Process, exec, run loop), sys (dispatch, most syscalls), vfs (fds, /dev),
                 procfs, cgroup, perm, seccomp, rlimit, rusage
                 fork, proctab, pidfd, signal, sigbox (signals between processes), timer, futex,
                 futex_shared (between processes)
                 waiter (all sleeping, AFD, WaitSet), events (poll/epoll), pipe, splice, inotify, locks, fpos, shm, sysvshm
                 net, bridge, ports, netlink, unix, pty, tty (console), relay (-t without console)
cli-runner       winlinux.exe: main, supervise (process outside the sandbox), runcfg, publish (-p)
docker-api       winlinux-dockerd.exe: http, api, exec, extra, images, build, dockerfile, netvol, dns,
                 events, state
```

Start of a container: `winlinux run` (supervisor, holds job and broker) → the same command under the
token → guest. Syscall: patched site → stub → `sys::dispatch` → result in rax.

## 6. Commands and debugging

- Quick gate, before each commit: `powershell -NoProfile -File scripts/init.ps1`, must print
  `ALL GREEN`. `-Stage 5` adds all real-image steps. Real programs: `bash scripts/sweep.sh -j 2 [NAME...]`
  (`elastic` alone, about 150 s).
- `winlinux run --strace IMAGE CMD`: every syscall; a last line that ends in `...` is where a thread
  is blocked. `WINLINUX_WARN=1`: unimplemented calls. `WINLINUX_TIMING=1`: fork/exec phases.
- One fixture: `winlinux run --host-elf target/fixtures/NAME alpine:3.20`, parameters with `-e K=V`.
- Hang: `scripts/stackscan.ps1 -ProcessId PID` for each winlinux.exe of the container.
- Only fails in the sandbox? Compare with `WINLINUX_NO_SANDBOX=1` (for `run` and `exec`). Who denied
  it: `cdbX64.exe -p PID -cf scripts/nt-denied.cdb < /dev/null` (F73).
- Races: `scripts/stress.sh 10` (F90). A failure in 1 of 40 runs is a bug, not noise.
- CI: workflow `conformance` runs LTP in Docker on Linux, then in winlinux on a Windows runner; the
  annotations list what passes only on Linux. Expected passes: `tests/conformance/ltp.txt`.
- CI: workflow `linux-reference` runs the fixtures on real Linux after each push. Failures without
  login: `GET https://api.github.com/repos/ArnavJade/Linux-Docker-for-Windows/check-runs/<job id>/annotations`.

## 7. What remains

Letters A to F are the issue numbers used in `docs/research/`. Details and designs for each line:
`docs/research/REMAINING.md`, section in brackets.

**Tickets**
- S6-03 conformance runs with LTP and gVisor tests [5]
- S5-04 containerd shim and snapshotter [6]
- S6-01 translating backend (DBT) for self-modifying code [7]; S6-02 linux/arm64 [8]

**Security, do not run images you do not trust** (D120 to D123)
- A container can reach the host's loopback and LAN (needs a WFP filter, administrator rights).
- Without `--storage-opt size=` a container can fill the disk; volumes never have a limit (as Docker).
- It can hold named mutexes that all containers share, and so block others.
- Planted links are refused (test with junctions; file symlinks need a right this machine lacks).
- Bridge networks are kept apart by the sender's own engine: a hostile container can cross them (D127)

**Speed**
- Still looked at every 10 ms: pipes that are full, ptys, inotify, the console (D124)
- B1 fork + exec about 35 ms in bash, 0.45 s with 300 MB of memory [4]; B14 `fs:` stubs 2.8 times slower; D6 no vDSO [9]

**Correctness, larger**
- B4 faults are dispatched on the guest stack: Go nil panics can damage a neighbour's stack [9]
- D3 linear decoding can patch data inside `.text` [9]
- D1 MAP_SHARED with MAP_FIXED, growing a shared mapping, shrinking a mapped file [9]
- C16 cause of the redb hang between processes unknown, avoided by the gate [10]
- B12 ptrace missing; A14 Linux AIO, A15 mqueue and SysV semaphores/messages missing (ENOSYS) [10]

**Smaller gaps** by area: [10]. dockerd (BuildKit, export/import, swarm): "Shortcuts" in
`docs/S5-docker-api.md`.

**Seen, not explained**
- `-m 64m` is too small for a shell pipeline (what each process commits was not measured).
- `ubuntu` in the sweep once failed with "Temporary failure resolving" while the WiFi changed. If it
  comes back on a steady network: `--strace`.

## 8. Research

`docs/research/REMAINING.md` is the research for the open work, cropped from the original document
and corrected with what we measured. The notes per area behind it (`A-io-ipc`, `B-process-signals`,
`C-filesystem`, `D-memory-cpu`, `E-F-tty-containment`) also describe work that is done since: read
only the section REMAINING.md names, and check the code before you believe an "open" there.

## 9. Next steps

1. `git log --oneline -5`, `git status`. `.archify/` and `.harness/sweep/` are untracked on purpose:
   leave them. Run the quick gate; fix regressions first.
2. Take the first open item, read its section in REMAINING.md:
   1. conformance runs [5]: they will show which smaller gaps matter
   2. containerd shim [6], then the rest
3. Per ticket: fixture or test, quick gate (`-Stage 5` when the engine changed), commit, then update
   §2/§7, `.harness/feature_list.json` and the archive. Long logs to `.harness/logs/`. Push only when
   the user says so, then read the CI result.
