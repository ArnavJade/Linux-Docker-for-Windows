# HANDOFF — winlinux (Linux containers on Windows, no VM)

> **Next agent: read this file once, then start at §9** (state of the branches: §11, CI results: §10). It holds only what you need to
> continue. Look the rest up when you need it, do not read it in full:
>
> | Need | Where |
> |---|---|
> | How to build what is left (designs, traps, exit gates) | `docs/REMAINING.md`, only the section of your task |
> | Why something was built this way: any `D12` / `F34` number here or in a code comment | `grep -n -A25 "\*\*D12\*\*" docs/archive/HANDOFF-archive.md` (findings: `"\*\*F34"`) |
> | **How we work and what comes next: levels of testing, cause cards, agents, order of work** | `docs/PIPELINE.md` |
| The tools that find a cause (trace against Linux, corpus) | `docs/archive/FASTER.md` |
> | dockerd endpoints and limits | `docs/docker-api.md` |
> | Original design document (881 KB, mostly images) | `docs/archive/original-design.md`: use grep, never read it whole |
>
> **Keep this file short.** After a ticket: change §2 and §7 in place, and add the decision (next
> D number) or finding (next F number) and the session log to the END of
> `docs/archive/HANDOFF-archive.md`. Next free numbers: D187, F171.

## 1. Goal

A translation layer that runs unmodified Linux x86-64 Docker containers natively on Windows,
without Hyper-V, WSL2 or any VM: load the ELF into a Windows process, run it on the CPU, translate
its syscalls to Win32/NT, provide the container file system (OCI layers) in user space. Test at all
levels: unit tests, Linux fixtures, the same fixtures on real Linux, real images.

## 2. What is implemented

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

## 3. Environment and toolchain (not obvious)

- Windows 11 Pro, 8 cores. **No MSVC, Windows SDK, WSL, Docker, gcc or clang.** Rust with
  `stable-x86_64-pc-windows-gnu` (`rust-toolchain.toml`).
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
  A new cloud container needs first: `apt-get install -y gcc-mingw-w64-x86-64 wine64`, `rustup target add --toolchain stable x86_64-pc-windows-gnu x86_64-unknown-linux-musl`, and a running `dockerd` for the fixtures.
- The release exe cannot be rebuilt while a winlinux or dockerd process runs (F63). `timeout` in Git
  Bash can leave processes behind (F19): stop only those you started.
- 25 GB of commit in total: heavy images (elastic, wordpress, mongo) alone or with `sweep.sh -j 2`,
  else Windows error 1450 (F62).
- `cargo test -p docker-api` needs `WINLINUX_EXE` = the release exe (F57).

## 4. Rules that new code must follow

- **Sandbox:** the engine runs under a restricted, low-integrity token. Whatever opens a Windows
  object by name, a file outside the store or a system service must work there: make and open named
  mutexes, events and sections only with `engine_vfs::named::*` (same signatures as Win32, whose own functions fail there for
  names, D137; a local `use windows_sys::...::*` hides them), with the attributes `sandbox::shared()` (between containers, dockerd) or
  `sandbox::private()` (one container), else add a broker request. Run `supervise::tests::confined` from PowerShell, not Git Bash (F104). The token cannot call `CreateProcess`, read `HKCU` or use RPC services
  (F70 to F72).
- Not AppContainer: it blocks loopback, and the bridge network is loopback (172.B.C.D is
  127.B.C.D, D102).
- Every transaction on a writable layer goes through `gate.rs` (D33); one overlay change is one
  transaction (D61).
- Touch guest memory only through `guest.rs` / `cpu::copy_guest` (gives EFAULT, D60, D73).
- `fork` starts a new process and sends it a snapshot: new state per fd or process must be added to
  `encode`/`decode` in `fork.rs`. State shared between processes lives in named `winlinux-*`
  sections (`named.rs`); a mutex left by a dead process is normal, carry on.
- Blocking calls sleep in `waiter.rs`: register, check again, sleep; every wake-up may be spurious.
  Whatever makes a file ready must call `f.edge(side)` or `waiters.notify()`, and whatever must end a
  thread's wait sets its `ThreadSig.wake` (D124). Do not hold the `Arc<OpenFile>` of a pipe or socket
  while you sleep: it delays the close.
- **Never open another process for its memory** (D159): ask it (`procask.rs`), or share a section (`window.rs`). Handles of other
  processes only through `engine_vfs::peer::open`; a test in peer.rs looks for everything else. Never touch lsass, SAM, the registry's
  security hives, other users' files or browsers' data. No script asks WMI for `Win32_Process`: Windows then opens every process with the right to read its memory, lsass.exe too (F126). The debugger of `faults.rs` (processes of our own container) has no right to their memory either (D161); `WINLINUX_NO_DEBUGGER=1`: without it. None of our exes may import ReadProcessMemory or WriteProcessMemory: the gate looks.
- A helper thread must not keep an `Arc<Process>` (F24).
- A passing fixture only shows that engine and test agree. Linux is the reference: read the CI
  result after each push (F78).
- Unsafe code in small modules, `// SAFETY:` on each block. Known limits: `// shortcut:` comments
  (`grep -rn "shortcut:" crates` lists them all).

## 5. Where things are

```
engine-abi       errno, flags, structs, syscall names
engine-vfs       store, registry, layer, inode, overlay, gate, pack (save/build), gc, hostfs (-v), sparse (holes),
                 sandbox (token, ACLs), broker
engine-cpu       mem (VMAs, arena), elf, cpu (enter/exit guest, VEH), rewrite, plan (cache),
                 functions + judge (code or data?),
                 backend (CpuBackend trait)
engine-syscalls  lib (Process, exec, run loop), sys (dispatch, most syscalls), vfs (fds, /dev),
                 procfs, cgroup, perm, seccomp, rlimit, rusage
                 fork, proctab, procself + procask (/proc/PID, asked from its owner), pidfd, ptrace, signal,
                 sigbox (signals and requests between processes), timer, futex,
                 futex_shared (between processes)
                 waiter (all sleeping, AFD, WaitSet), events (poll/epoll), pipe, splice, inotify, locks, fpos, shm, sysvshm, sysvipc
                 net, tcp, udp, icmp (ping), sockopt, bridge, ports, netlink, errqueue (IP_RECVERR),
                 procnet (/proc/net, sysfs of interfaces), unix, pty, tty (console), relay (-t without console)
cli-runner       winlinux.exe: main, supervise (process outside the sandbox), runcfg, publish (-p)
docker-api       winlinux-dockerd.exe: http, api, exec, extra, images, build, dockerfile, netvol, dns,
                 events, state
```

Start of a container: `winlinux run` (supervisor, holds job and broker) → the same command under the
token → guest. Syscall: patched site → stub → `sys::dispatch` → result in rax.

## 6. Commands and debugging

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

## 7. What remains

Letters A to F are the issue numbers used in `docs/research/`. Details and designs for each line:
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

## 8. Research

`docs/REMAINING.md` is the research for the open work, cropped from the original document
and corrected with what we measured. The notes per area behind it (`A-io-ipc`, `B-process-signals`,
`C-filesystem`, `D-memory-cpu`, `E-F-tty-containment`) also describe work that is done since: read
only the section REMAINING.md names, and check the code before you believe an "open" there.

## 9. Next steps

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

## 10. CI on GitHub: how to read results and logs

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

## 11. State of the branches (session 15)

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
