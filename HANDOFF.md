# HANDOFF — winlinux (Linux containers on Windows, no VM)

> **Next agent: read this file once, then start at §9** (first the CI results, §10, then the merges, §11). It holds only what you need to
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
> `docs/HANDOFF-archive.md`. Next free numbers: D132, F100.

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
| CPU, memory | ELF loader, syscall and `fs:` rewriter with cached plans, 4 KiB VMAs, MAP_SHARED, memfd |
| Processes | fork/exec/wait, clone3, pidfd, threads, futex (incl. PI), signals with async injection, job control, sessions, /proc, rlimits, timers |
| I/O | pipes, FIFOs, poll/select/epoll (incl. EPOLLET), all event-driven, eventfd, timerfd, signalfd, inotify, splice, locks, ptys, console, SysV shared memory, semaphores and message queues |
| Network | TCP/UDP/IPv6, host and bridge networks (isolated from each other, `--internal`), `-p`, container DNS, NETLINK_ROUTE dumps, AF_UNIX with SCM_RIGHTS |
| Containment | restricted token + supervisor + broker, a SID per container and per volume, disk and tmpfs size limits (ENOSPC, real `df`), job limits with real cgroup files, DAC permissions, capability model, seccomp filters, chroot |
| Docker | `winlinux-dockerd.exe`: the real docker CLI and compose work (run, exec, attach, tty, cp, logs, events, stats, networks, volumes, healthchecks, restart policies, classic build) |

About 70 % of the goal (estimate of session 12: common images 90 %, exact Linux behaviour 60 %, Docker integration 80 %,
security 65 %, arm64 and self-modifying code 5 %; 22 of 26 tickets). **Nothing in §11 is in this table: it is not merged.**

Last checks. Session 11: `init.ps1 -Stage 5` ALL GREEN, 41 images in `scripts/sweep.sh` work. Session 12, branch `s12`:
quick gate ALL GREEN at the start (`fa307b8`); all fixtures passed on real Linux (`a162507`, `3dd11cb`); LTP 575 and 577
of 967 in two CI rounds on the same engine code. After the signal fix `6f17dd9`: clippy and the tests of engine-cpu and
engine-syscalls pass; **its CI result was not read, and `-Stage 5` was not run on it.**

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
                 waiter (all sleeping, AFD, WaitSet), events (poll/epoll), pipe, splice, inotify, locks, fpos, shm, sysvshm, sysvipc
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
- Hang: first `scripts/stackscan.ps1 -ProcessId PID` for each winlinux.exe of the container, while it hangs. A Go
  program prints its goroutines on `winlinux exec CID kill -QUIT PID`. `--strace` can hide a race (F95).
- Only fails in the sandbox? Compare with `WINLINUX_NO_SANDBOX=1` (for `run` and `exec`). Who denied
  it: `cdbX64.exe -p PID -cf scripts/nt-denied.cdb < /dev/null` (F73).
- Races: `scripts/stress.sh 10` (F90). A failure in 1 of 40 runs is a bug, not noise.
- CI (LTP, fixtures on real Linux) and how to read its results: §10.

## 7. What remains

Letters A to F are the issue numbers used in `docs/research/`. Details and designs for each line:
`docs/research/REMAINING.md`, section in brackets.

**Tickets**
- S6-03 conformance runs: LTP runs in CI, 392 tests fail, each with its reason (`docs/research/LTP-failures.txt`); gVisor
  workflow written, no result seen (branch `s12-gvisor`) [5]
- S5-04 containerd shim and snapshotter: written, not proven with a real containerd (branch `s12-containerd`) [6]
- S6-01 self-modifying code: design only (branch `s12-rewriter`) [7]; S6-02 linux/arm64: not started [8]
- Not started either: ptrace + kcmp + process_vm_* + pidfd_getfd, fork speed (B1), dockerd gaps, vDSO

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
- B12 ptrace missing; A14 Linux AIO, A15 POSIX queues (mqueue) missing (ENOSYS) [10]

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

The user stopped all development in the middle of session 12. Nothing runs, nothing is half edited in the main checkout.

1. `git switch s12`. `git log --oneline -8`, `git status`. `.archify/` and `.harness/sweep/` are untracked on purpose:
   leave them. Run the quick gate.
2. Read the three CI results that nobody has read yet (§10, table). Fix what they show on `s12` first.
3. Merge the branches of §11 one after the other, in the order given there. After each merge: build, the fixtures of
   that branch, quick gate. After every second or third: `init.ps1 -Stage 5`, and a push of `s12` for the LTP round
   (the user allowed GitHub Actions for the Linux side; `main` was not touched and is changed only when the user says so).
4. Per merge: put the tests that newly pass into `tests/conformance/ltp.txt` (only those that passed in two rounds),
   update §2/§7, `.harness/feature_list.json` and the archive.
5. Then the "not started" parts of §11 and §7, by area, from `docs/research/LTP-failures.txt`.

**Several agents at once** (worked in session 12): rules in `.harness/notes/agent-brief.md`; give each one its own area and
`isolation: worktree`, and tell it to run `git merge --ff-only s12` first. Limits measured: 8 building agents bring this machine
to 100 % CPU, a `git status` then takes minutes, and time-measuring tests lie. 4 or 5 are better. Merge each branch
as soon as its first commit works: eight unmerged branches at the end are the price of not doing that.
`init.ps1 -Stage 5` uses fixed names (port 23750, pipe `wl_gate`): only one at a time. Agents share one scratchpad folder:
each needs a subfolder of its own. Stop processes with PowerShell `Stop-Process -Id`, not `taskkill /F` from Git Bash (F95).

## 10. CI on GitHub: how to read results and logs

There is **no GitHub login and no `gh`** on this machine. `git push` works. The repository is public: states and
**annotations** can be read without a login, but log files and artifacts cannot (HTTP 403). So every workflow writes
what matters into annotations. If a new workflow or step can fail, make it do the same, else its reason is lost.

**The tool:** `scripts/ci-results.sh`

```
bash scripts/ci-results.sh COMMIT              # states of all jobs of that commit, 1 request
bash scripts/ci-results.sh COMMIT .harness/ltp-NAME   # annotations of all jobs into NAME/<job>.txt, 1 request PER JOB
```

- **60 requests an hour** for this machine, all agents together. A full LTP fetch costs 14. Look at states every 3 to 4
  minutes at most, fetch annotations once, when all jobs are `completed`. How many are left (this costs nothing):
  `curl -s https://api.github.com/rate_limit`. When they are used up, the script prints a Python `JSONDecodeError`: that is
  the limit, not a failed run.
- Only a commit that was the tip of a push has runs. `completed success` of the LTP jobs only means that no pinned test
  broke; the failures are in the annotations.
- `.harness/ltp*/` is ignored by git. The folders `ltp` (`a162507`) and `ltp2` (`3dd11cb`) hold the two rounds of session 12.

**Not read yet, start here:**

| Commit | Workflow | What to look for |
|---|---|---|
| `6f17dd9` (`s12`) | `conformance`, `linux-reference` | `sigaltstack01` passes on every runner. The title `pass N on ...` names the CPU: `Intel64 Family 6 Model 143` or `207` has AMX and would confirm F96. The fixture `signals` on real Linux |
| `16f07ea` (`wip/containerd`) | `containerd` | Does `ctr run` print `ok` with containerd 2.0.7 and 2.4.3? Check the two likely mistakes in the test script (§11) first |
| `76282ba` (`wip/gvisor`) | `gvisor` | Does the Linux job finish (Bazel build, limit 180 min)? Annotation `build of the tests` holds the reason if not |

**What the files contain** (`windows_(N).txt`): `===== LEVEL why N-xx` blocks with `## TEST FAIL|SKIP|HANG` and the test's own
complaints; one block `===== notice pass N on CPU` with the names that passed; `these used to pass` = a pinned test broke
(the job is red). All passing names of a round, and what changed between two rounds:

```
cat .harness/ltp-NAME/windows* | awk '/^===== notice pass/{p=1;next} /^=====/{p=0} p' | tr ' ' '\n' | grep -v '^$' | sort > .harness/ltp-NAME/pass.txt
comm -3 .harness/ltp/pass.txt .harness/ltp-NAME/pass.txt
```

A test that changes between two rounds on the same code is a real finding, not noise: this is how F96 and F97 were found.
gVisor results are packed: `scripts/gvisor.sh unpack DIR` (on its branch) makes a table of them.

**Full logs** need a login: the user can open https://github.com/ArnavJade/Linux-Docker-for-Windows/actions, choose the run and
the job, and paste the part you name, or download the artifact `winlinux-results-N` (one log per failed test). Ask for that only
if the annotations do not hold the reason. Never ask for a token or a password.

**The workflows**

| Workflow | Runs on | Does |
|---|---|---|
| `linux-reference` | every push | all fixtures on real Linux (Docker), about 2 min |
| `conformance` | push that touches `crates/`, `tests/conformance/` or itself; not on `wip/**` | LTP on Linux (cached), then in winlinux on 10 runners, about 12 min |
| `containerd`, `gvisor` | only on their branches so far | see §11. Before merging set both to `branches-ignore: ["wip/**"]` |

A new push to the same branch cancels the LTP run in progress: wait for the results before you push again.

## 11. Session 12: what the agents built (stopped by the user, not merged)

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
