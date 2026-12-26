# HANDOFF: winlinux (Linux containers on Windows, no VM)

> Read this once, then `docs/PIPELINE.md`: how we work, and in §5 which step is **next**. This file holds state, traps and the next step, no history.
>
> | Need | Where |
> |---|---|
> | What works, where things are in the code | `docs/ARCHITECTURE.md` |
> | How to build what is left (designs, traps, exit gates) | `docs/REMAINING.md`, only the section of your task |
> | The reason for any `D12` / `F34` here or in a comment | `grep -n -A25 "\*\*D12\*\*" docs/archive/HANDOFF-archive.md` (findings: `"\*\*F34"`) |
> | Which tests pass, with the commit of each result | `tests/status.tsv` |
> | dockerd, containerd | `docs/docker-api.md`, `docs/containerd.md` |
> | Original design (881 KB) | `docs/archive/original-design.md`: grep, never read it whole |
>
> **Under 120 lines.** Change it in place; decisions (next: D193), findings (next: F193) and logs go to the END of `docs/archive/HANDOFF-archive.md`.

## 1. Goal

A translation layer that runs unmodified Linux x86-64 Docker containers natively on Windows, without Hyper-V, WSL2 or any VM: load the ELF into a
Windows process, run it on the CPU, translate its system calls to Win32/NT, provide the container's files (OCI layers) in user space.
**All images are to run; performance comes second** (the user, 2026-12-24). Out of reach without a Linux kernel: modules, eBPF, KVM, real mounts.

## 2. State

- `main` holds all work up to 2026-12-26: batches 1, 2 and 3 of step 6. **Only batch 1 (`87ea9a2`) has passed a full run**, 51846261159 (`c779441`, 2026-12-25 20:51 UTC): LTP **919** of the 967 tests that pass on Linux, containerd,
  dockerd, 20 images and the gate; only `unit-tests` was red, a fault of that test (F186), and is green since `c829b60` with the same engine (run 51848816310). The user agreed to the merge on that ground.
  Batch 2 (F169, F184, F188): gate green at `f82f431` (run 51911210191). Batch 3 (`docs/PROBLEMS.md`): level 1 green at `1181442` (run 51980904449); its last fix (P21) is not in `main` yet. The next full run is due from 2026-12-26 20:51 UTC, for both.
- Images: count them in `tests/status.tsv`. gVisor: 11,090 cases passed at `6de103a`, 859 failed; not run since. A pass from before `34d314a` (memory layout, D172) says little about the present engine.
- **Waiting for a run of their own on Windows** (level 0 is green, cards in their `docs/PROBLEMS.md`): `clonevm` (P1: memory shared after `clone`; `lsan`); `bindm` (P24: symlinks, modes, owners in folders of the host); `dopts` on top of it (P25, P26: options of `docker run`, Linux paths as mount sources). Not to be merged into the branch of batches 2 and 3 before its full run.
  Only `clonevm` is on GitHub; the other two exist in the cloud container alone until the user agrees to push them.
- Branches: work happens on one `claude/...` branch and goes into `main`. `s12`, `s14`, `wip/*` and the older `claude/*` branches hold nothing that `main` lacks.

## 3. Environment and toolchain (not obvious)

- `x86_64-pc-windows-gnu`, no MSVC. The version is pinned in `rust-toolchain.toml` and nowhere else.
- **No dependency with C code** (ring, aws-lc, zstd-sys, anything with `cc`), **none with raw-dylib**. Signs of raw-dylib: "error calling dlltool" in the build,
  or a crash at startup in an unknown module. `vendor/windows-link` replaces windows-link for this reason, `schannel` is pinned to `=0.1.27` (F4).
- A new cloud container needs `scripts/dev/cross.sh setup` and a running `dockerd` (`nohup dockerd &`). Then `scripts/dev/cross.sh build|clippy|test|fixtures`. **The engine runs there too**, under a patched Wine: `scripts/dev/wine.sh setup`, `wine.sh run ...`, `truth.py engine NAME` (D191). Windows only in CI (§8).
- **The company's Windows machine is out of use** (F121): its Sophos reported winlinux.exe as "Creds_4a (T1003.001)", credential dumping, on 2026-12-24. The exe must not get there
  until its administrators allow it. Only they can see what triggered it (Sophos Central, threat graph of 2026-12-24 07:10); the cause we removed (D159, D161) is inferred.
- Linux fixtures: `tests/fixtures/*.rs`, built with rust-lld into `target/fixtures/NAME` (and `NAME_nopie`) by `scripts/dev/build-fixtures.ps1` or `cross.sh fixtures`. Add new ones to `scripts/ci/init.ps1`
  (`run_fixtures.rs`, that is `cargo test`, only runs those that do not fork). Assert only what Linux does.
- On Windows: `MSYS_NO_PATHCONV=1` before `winlinux.exe` with Linux paths in Git Bash; PowerShell 5.1 drops double quotes in arguments of native programs (F46, F66); step logs are UTF-16 and lack stderr (F53);
  the release exe cannot be rebuilt while a winlinux or dockerd process runs (F63). `cargo test -p docker-api` needs `WINLINUX_EXE` = the release exe (F57).
- Data: `%LOCALAPPDATA%\winlinux`, or `WINLINUX_ROOT`. Use a root of your own to test prune/rmi.

## 4. Rules that new code must follow

- **Sandbox:** the engine runs under a restricted, low-integrity token. Whatever opens a Windows object by name, a file outside the store or a system service must work there: make and open
  named mutexes, events and sections only with `engine_vfs::named::*` (same signatures as Win32, whose own functions fail there for names, D137; a local `use windows_sys::...::*` hides
  them), with the attributes `sandbox::shared()` (between containers, dockerd) or `sandbox::private()` (one container), else add a broker request. Run `supervise::tests::confined` from
  PowerShell, not Git Bash (F104). The token cannot call `CreateProcess`, read `HKCU` or use RPC services (F70 to F72).
- Not AppContainer: it blocks loopback, and the bridge network is loopback (172.B.C.D is 127.B.C.D, D102).
- Every transaction on a writable layer goes through `gate.rs` (D33); one overlay change is one transaction (D61).
- Touch guest memory only through `guest.rs` / `cpu::copy_guest` (gives EFAULT, D60, D73).
- `fork` starts a new process and sends it a snapshot: new state per fd or process must be added to `encode`/`decode` in `fork.rs`. The parent goes on before the child has read it: what the child must hold from the start goes by handle, never by name (F188). State shared between processes lives in named `winlinux-*`
  sections (`named.rs`); a mutex left by a dead process is normal, carry on.
- Blocking calls sleep in `waiter.rs`: register, check again, sleep; every wake-up may be spurious. Whatever makes a file ready must call `f.edge(side)` or `waiters.notify()`, and whatever
  must end a thread's wait sets its `ThreadSig.wake` (D124). Do not hold the `Arc<OpenFile>` of a pipe or socket while you sleep: it delays the close.
- **Never open another process for its memory** (D159): ask it (`procask.rs`), or share a section (`window.rs`). Handles of other processes only through `engine_vfs::peer::open`; a test in
  peer.rs looks for everything else. Never touch lsass, SAM, the registry's security hives, other users' files or browsers' data. No script asks WMI for `Win32_Process`: Windows then opens
  every process with the right to read its memory, lsass.exe too (F126). The debugger of `faults.rs` (processes of our own container) has no right to their memory either (D161);
  `WINLINUX_NO_DEBUGGER=1`: without it. None of our exes may import ReadProcessMemory or WriteProcessMemory: the gate looks.
- A helper thread must not keep an `Arc<Process>` (F24).
- A passing fixture only shows that engine and test agree. Linux is the reference: read the CI result after each push (F78).
- Unsafe code in small modules, `// SAFETY:` on each block. Known limits: `// shortcut:` comments (`grep -rn "shortcut:" crates` lists them all).

## 5. Where things are

`docs/ARCHITECTURE.md`. Two rules from merges: remove fds with `FdTable::take`/`close`, never `fds[i] = None`; `truncate(p, f, len)` is the one way to change a file's size. Two builds with different layouts of the shared sections must not run in one container.

## 6. Commands and debugging

- Quick gate, before each commit: `powershell -NoProfile -File scripts/ci/init.ps1`, must print `ALL GREEN`. `-Stage 5` adds all real-image steps, `-Stage 6` arm64. Real programs: `bash
  scripts/ci/sweep.sh -j 2 [NAME...]` (`elastic` alone, about 150 s).
- **An image fails: do not guess.** `[sweep: NAME]` in a commit message runs it on Windows, traces it and says where it first differs from Linux (`docs/PIPELINE.md` §8).
- `winlinux run --strace IMAGE CMD`: every syscall as `[strace PID TID] name(paths, fd<file>, ...) = result`; a last line that ends in `...` is where a thread is blocked.
  `scripts/debug/diverge.py tests/truth/images/NAME.gz OUTPUT` compares it with Linux. `WINLINUX_WARN=1`: unimplemented calls. `WINLINUX_TIMING=1`: fork/exec phases.
- One fixture: `winlinux run --security-opt seccomp=unconfined --host-elf target/fixtures/NAME alpine:3.20` (some need calls that Docker's profile refuses), parameters with `-e K=V`.
- Something fails only here and not without `--security-opt seccomp=unconfined`: see `seccomp::profile` (D154).
- Hang: first `scripts/debug/stackscan.ps1 -ProcessId PID` for each winlinux.exe of the container, while it hangs. A Go program prints its goroutines on `winlinux exec CID kill -QUIT PID`.
  `--strace` can hide a race (F95).
- Only fails in the sandbox? Compare with `WINLINUX_NO_SANDBOX=1` (for `run` and `exec`). Who denied it: `cdbX64.exe -p PID -cf scripts/debug/nt-denied.cdb < /dev/null` (F73).
- Races: `scripts/debug/stress.sh 10` (F90). A failure in 1 of 40 runs is a bug, not noise.

## 7. What remains

`[n]`: section of `docs/REMAINING.md`. The full lists as of 2026-12-25 are at the end of the archive.

- **Images that fail:** `tests/status.tsv`. The core set passes, `crac`, `rspamd`, `tcpdump` and `freeradius` too since 2026-12-25. No test has a FAIL as its last result (the 35 of `7b0abb8` pass), but most results are of older engines. SQL Server answers a query; CLR, Agent and load were not tried.
- **Where hard failures come from:** the bytes of a `syscall` in data (F134, F161, F164). An unexplained crash, or a call that returns 0xC0000005: look at `plan.rs`, `judge.rs`, `mem/jit.rs` first, and run `scripts/dev/corpus.sh IMAGE`.
  A program with addresses of its own: `ARENA_BASE`, `PROGRAMS`, `ensure_most` in `mem.rs` (D172).
- `s3-redis-bgsave` waits a fixed 1.5 s for the disk, as `s3-postgres` did (F168).
- **LTP, 14 left:** setns/clone of namespaces, ptrace08 to 10, epoll01, inotify09 (hang; timerfd_settime02, a race test, passed once), fork14 and fcntl14 (slow), futex_cmp_requeue01, kcmp03, prctl10, name_to_handle_at03, connect02 [5].
- **gVisor:** ports bound twice, `/proc`, ptrace and seccomp per thread, keys, multicast, tty jobs, aio's ring; ACLs (D163), IP_RECVERR (D180) and packet sockets (F183) were built after its last run [5, 10].
- **Security: do not run images you do not trust** (D120 to D123): a container reaches the host's loopback and LAN, can fill the disk without `--storage-opt size=`, can hold mutexes that all containers share, and can cross bridge networks (D127) [1].
- **arm64:** the gate compares 16 fixtures with Linux. Missing: the containerd shim, ptrace, FP16 [8]. **Speed:** fork + exec about 28 ms, 0.12 s with 300 MB [4], `fs:` stubs [9]; pipes that are full, ptys, inotify and the console are polled every 10 ms (D124).
- **Not explained:** the redb hang between processes, avoided by the gate (C16) [10]; `-m 64m` is too small for a shell pipeline; `owner.lock of ... could be had after` in a log means F157 again.

## 8. CI on GitHub

**Few runs** (the user's rule): one Windows run per batch, a full run before `main` at most once a day, never more than 20 images in a run, never all images.
`git fetch` and look at the runs of `main` before you start one: a merge that touches `crates/` starts a full run by itself. A new push to a branch cancels its run in progress.

| Workflow | Starts with | Does |
|---|---|---|
| `ci`, level 1 | a push to `claude/**` that touches the engine, fixtures or `scripts/ci` | one build; the gate (`init.ps1 -Stage 6`) without clippy, unit tests and dockerd; 12 guard images and up to 8 that use what changed |
| `ci`, level 2 | a push to `main`, `[level: 2]`, or by hand | one build; the whole gate with who opened lsass.exe, Defender and `bench.sh`; LTP on 10 runners; two versions of containerd; 20 images of the core set, stalest first |
| `linux-reference` | by hand | asks Linux what `tests/truth` lacks, and nothing else; then `python3 scripts/ci/truth.py import RUN_ID` |
| `probe` | a change of `scripts/ci/probe.sh` | a single question to Windows; lines with `##` are the answer |
| `gvisor` | by hand | 1 to 3 hours |

In the message of the last commit: `[skip ci]`: nothing runs. `[gate: REGEX]`, `[sweep: NAMES]`: only these. `[level: 1] [sweep: NAMES]`: level 1 with these images first. `[trace]`: compare images that pass with Linux too.
`Calls: bind, socketpair` (or `all`, `none`) in each commit that touches the engine: `scripts/ci/affected.py` chooses images and marks results stale by it.
After a run: `python3 scripts/dev/status.py` writes `tests/status.tsv`; `--sum` counts.
Results are in annotations: `bash scripts/dev/ci-results.sh COMMIT [OUTDIR SUITE]` (without a login 60 requests an hour), logs with `gh api repos/arnavjade/linux-docker-for-windows/actions/jobs/JOB/logs`. Artifacts cannot be downloaded in a cloud session.
A test that changes between two runs of the same code is a finding, not noise (F96, F97).

## 9. Next steps

`docs/PIPELINE.md` §5, the step marked **next**. The user had batch 3 merged into `main` before its run on Windows (D193): until a full run is green, go back to `87ea9a2` for a known good state.
**`docs/PROBLEMS.md`** lists every open problem with its cause card and state. No code for a problem without a complete card. Second run on Windows (51980904449, `1181442`): gate green,
20 of 20 images pass. In the first one a machine with ten images never ended (**P22, cause not known**, did not come again). Next: the full run `[level: 2] [sweep: factorio yjit]`, then merge into `main` with `[skip ci]`. `lsan` (P1) and P20 come after that, alone.
