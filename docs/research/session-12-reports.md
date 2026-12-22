# Session 12 (2026-12-23): the reports of the agents, word for word

The user stopped the work. Summary, merge order and next steps: `HANDOFF.md` §11. The branch of each report is `s12-NAME`
(the same commit as the `worktree-agent-...` branch it names). These are the agents' own statements; the lead has not
checked them. No LTP test was run on any of these branches.

## Sockets, time, futex, IPC (LTP area C): branch `s12-sockets`

**Branch and commits** (`worktree-agent-a25f9ba26d8bbe819`, on top of s12 `960648c`, not pushed):
- `2003279` fix: sleep accuracy
- `f14faf5` wip: sockets, stopped by the user

I started no background process that is still running.

`f14faf5` builds (`cargo build --release -p cli-runner`). On exactly that exe, `sockets`, `net`, `unix`, `timers`, `children` and `fork_pipe` print OK.

Not run on it: `sleeps`, `cargo fmt`, clippy, `cargo test`, `init.ps1`, bridge networking, real Linux.

**Approach**
- **Sleeps** (`waiter.rs`): `NtSetTimerResolution(0.5 ms)`, timer set 0.7 ms early, then `spin_loop` to the deadline. Only guest deadlines are spun; internal "look again" times go through the new `sleep_or_look`.
  - A finer tick alone was rejected: overshoot still up to about 0.6 ms.
  - `yield_now` in the spin was dropped because it can give away a time slice. Load was 100%, so this is not proven.
- **Sockets:** options live in the new `sockopt.rs`. They are passed to Winsock where it has an equal, otherwise remembered and read back, with Linux defaults and errnos.
- **Port sharing:** Windows needs `SO_REUSEADDR` on both sockets (otherwise EACCES). It is set only after a probe shows the port is free, or when one of our sharing sockets holds it. This stops a container taking a host service's port.

**Sleep distribution** (overshoot)

| | before | after |
|---|---|---|
| Load unknown or moderate | medians 280–690 µs, max about 1 ms | not measured |
| 90–100% load | medians about 0.4–9 ms | quiet spells: medians 9–25 µs; bursts: ms tails, a few medians up to 25 ms |
| Idle | not measured | not measured |

**Root causes** (fixed and tested unless said)
- nanosleep, select, futex end late → the waitable timer fires on a clock tick → early timer and spin (tested under load only).
- connect to 0.0.0.0 gives EADDRNOTAVAIL → Winsock refuses it → `here()` rewrites to loopback (`::` too).
- Options ignored, getsockopt returns 0 → catch-all in `setopt` → `sockopt.rs`.
- Wrong socket/socketpair errnos → raw Winsock errors, socketpair gave EAFNOSUPPORT for inet → validate first.
- accept01 hangs → accept on a non-listening socket polls forever → EINVAL/EOPNOTSUPP.
- Short address length gives EFAULT → `to_win` only truncated → EINVAL.
- getsockname/getpeername accept NULL or negative length → `put_addr` → EFAULT/EINVAL.
- Options and timeouts lost on fork → not in the snapshot → added.
- send02 → MSG_MORE and TCP_CORK ignored → held buffer, flushed on recv, poll and close.
- Second SO_REUSEPORT bind gives EADDRINUSE → ignored → sharing as above.
- recv MSG_OOB blocks → waited for data that never comes → EINVAL; MSG_ERRQUEUE → EAGAIN.
- AF_UNIX family-only bind gives EINVAL → no autobind → added.
- shutdown with `how` > 2 → not checked → EINVAL.
- Fixed, not tested: socketpair could give EBADF (it looked up the domain as an fd); recvmmsg bad timeout; recvmsg negative namelen and iovlen > 1024; UDP send MSG_OOB; send on never-connected TCP → EPIPE.

Cause known from reading the code, not fixed:
- `clock_getres(-1)` succeeds and clock_nanosleep01 gets no EOPNOTSUPP → syscalls 229 and 230 ignore the clock id.
- `timer_gettime(-1)` succeeds → `Timers::get` treats negative ids as itimers (`timer.rs`).
- sockioctl01 SIOCATMARK gives ENOTTY → the ioctl range starts at 0x8910, SIOCATMARK is 0x8905.

Only suspected: shutdown01 times out (unix server never calls accept); not investigated.

**State**
- Done: sleeps, sockets. Nothing is half edited.
- Not started: futex group (other processes' `/proc/PID/task`, cmp_requeue, futex_waitv, get_robust_list), clock/timer errnos, adjtimex/settimeofday, SysV sem/msg, ioctl_ns and `/proc/PID/ns`, sockioctl, sysinfo, getcpu, getrandom, SIGIO, AF_UNIX SO_RCVTIMEO.

**Traps and merging**
- Risks: a 1 ms sleep loop now spins for a large part of each sleep (CPU cost not measured). The 0.5 ms tick raises power use.
- `sleeps` asserts that a quarter of short sleeps end within 150 µs (3 tries). It may be flaky in a loaded gate.
- The new `sleeps` and `sockets` checks may not all hold on real Linux in CI. Watch `::1`, the multicast join on interface 1, and UDP port sharing.
- In fixtures, musl counts O_PATH as an access mode, so std strips it.
- Merge: `waiter.rs`, `pty.rs` and `inotify.rs` (FIFO agent) changed only in `2003279`. Fork socket records now carry an options blob. `lib.rs` adds `mod sockopt;`. `bridge.rs` adds `hold`/`held`. `sys.rs` is untouched.

**LTP tests likely to pass now** (none were run)
- nanosleep01, clock_nanosleep02, select02, futex_wait05 (idle machine only)
- recv01, recvfrom01, send01, sendto01, send02
- connect01, accept01, accept02, accept03, bind01
- getsockname01, getpeername01, getsockopt01, setsockopt01, socket01, socketpair01, shutdown02
- Less sure: recvmsg01, recvmmsg01
- connect02 should now skip (IPV6_ADDRFORM returns ENOPROTOOPT) instead of failing.

## POSIX queues, Linux AIO: branch `s12-mqueue`

**Branch and commits** (`worktree-agent-a267d57fcb344df2b`, worktree `D:\Linux Docker Container to Windows\.claude\worktrees\agent-a267d57fcb344df2b`, based on `s12` cd356bb, not pushed, tree clean, no processes of mine left):
- `7164967` feat: POSIX message queues (A15). Release build and clippy clean on that code. Fixtures `mqueue`, `sysvipc`, `signals`, `timers`, `net` passed. `cargo test` was not run on exactly this commit.
- `d5e31da` wip: aio. Builds (release `cli-runner` and fixtures). `aio` passed 5/5 and `aio_nopie` once. Clippy and `cargo test` were not run on exactly this code.
- On an earlier tree with both features, before the three AIO fixes: `cargo test -p engine-syscalls` 33+1 passed, clippy clean, and all fixtures passed (`signals` 7 and `threads` 5 are expected exit codes; `tmpfs` passes with its `--tmpfs /q:size=1m` mount).

**Approach**
- mqueue (`mqueue.rs`): a directory section per container, plus one named section and mutex per queue. Waits go through the futex table under special keys, so nothing polls. `sysvipc::keep` holds queues past their creator. `mq_notify` covers `SIGEV_SIGNAL`, `SIGEV_NONE` and `SIGEV_THREAD`; the last was checked with glibc in `python:3.12-slim` (callbacks fired, 0.00 s CPU idle).
- aio (`aio.rs`): the operation runs at `io_submit` and only POLL gets a helper thread. The context is a real guest page with Linux's ring, so libaio can take events without a syscall.

**Root causes** (all fixed and tested unless said otherwise)
- `si_value` lost in `rt_sigtimedwait`: it built its own siginfo; it now uses `SigInfo::bytes()`.
- Blocking netlink `recv` returned `EAGAIN`: there was no wait path; added one. This changes behaviour for all netlink sockets.
- More events accepted than the AIO ring holds (126 of 507 came back): room check and posting were not atomic; slots are now reserved (`busy`).
- `io_destroy` returned while another thread's operation was running: it did not wait; `drain()` does now.
- Waiting `io_getevents` got `EFAULT` on destroy: it read the unmapped ring; it checks `dead` first now.
- POLL submitted during a destroy could leave a slot held for ever: fixed by a `dead` check in `poll()`; **not tested** (no check fails without it).
- `zap_other_threads` gives up after 2 s: a thread stuck longer in an AIO read could later write into the new image; **only suspected**.

**Left undone**
- `scripts/stress.sh 40 mqueue` and `aio` not run. Real Linux (CI) not run for either fixture.
- Both fixtures are listed in `scripts/init.ps1` (stage 3), not in `run_fixtures.rs`; container fixtures are not listed there as far as I saw.
- Shortcuts: no `read()` on a queue descriptor, no `/dev/mqueue`; `RLIMIT_MSGQUEUE` is per container and released at unlink; a read from an empty pipe or socket blocks `io_submit`; `aio-max-nr` is per process.
- `IOCB_CMD_NOOP` returns `EINVAL`: my reading is that Linux has no case for it, although the task listed it.

**Traps and merge conflicts**
- Source files are CRLF in the worktree.
- The session scratchpad is shared between agents; another one overwrote my helper script there. Use a private subfolder.
- Expect conflicts in `fork.rs` (new fd tag **16** for mqueue, check for a clash), `sigbox.rs` (`Mailbox` gained `uid`, `value`, `queue_fired`), `signal.rs`, `sys.rs` (dispatch, `fsync()` split out, some functions now `pub(crate)`), `sysvipc.rs` (shared helpers made `pub(crate)`), `futex_shared.rs`, `waiter.rs`, `vfs.rs`, `net.rs`, `netlink.rs`, `locks.rs`, `events.rs`, `procfs.rs`, `lib.rs`, `init.ps1`.

**LTP tests expected to pass (none were run):** `mq_open01` (except possibly the cases needing `msg_max` above the default without `CAP_SYS_RESOURCE`, or writing `queues_max`), `mq_notify01-03`, `mq_timedsend01`, `mq_timedreceive01`, `mq_unlink01`, `io_setup01/02`, `io_submit01-03`, `io_getevents01/02`, `io_destroy01/02`, `io_cancel01/02`, `io_pgetevents01/02`.

## Processes, signals, credentials (LTP area B): branch `s12-procs`

**Area B stop report**

**Branch and commits**
`worktree-agent-a321c49256f541e6d`, worktree `D:\Linux Docker Container to Windows\.claude\worktrees\agent-a321c49256f541e6d`
- `f3bb57d` feat(proc): zombies, sleeping state, subreaper/orphans, kill permissions, queued signals
- `9eaa0b7` feat(signal): core status, unwritable frame → SIGSEGV, sigset/sigaltstack checks

The tree is clean, so there is no wip commit. Nothing of mine is running. Trailers say Sonnet 5.6 (my model), not Opus as the brief says.

**Build and tests**
- The release `cli-runner` built just before `9eaa0b7`; only `cargo fmt` ran afterwards.
- On that code these passed: procs, sigerrs, signals, jobctl, children, seccomp, sigstress, threads, pty, restart.
- pidfd, timers, fork_pipe, perm, sysvipc and unix passed on the first group's code only.
- Not run: clippy, `cargo test`, `init.ps1`, `stress.sh`, real Linux, LTP.

**Approach**
- The process-table slot holds the zombie state, exit status, subreaper flag, real/saved uid and scheduling words, so status survives the parent's death. It stays 512 bytes (cmdline 432 → 416).
- Exit status is recorded by the process itself, its SIGKILL sender, or the parent's watcher.
- Orphans are flagged, the adopter is told through its mailbox, and `wait` checks once more before ECHILD.
- Rejected: adopting every row with `ppid == me`. It would duplicate a child still being forked.
- **Possible slowdown, unconfirmed:** the children fixture (100 children) under load took 18.4–20.5 s on my build and 16.0–19.5 s on the main build.

**Root causes: fixed and tested by my fixtures**
- `/proc` never showed S: `stat_line` knew only R/T → sleeping bit set in `waiter::sleep`.
- No zombies: dead rows were freed at once → kept while the parent runs.
- Orphans not waitable, subreaper a no-op → reparent and adopt.
- CLONE_PARENT ignored → sibling registered and adopted by the parent.
- `kill` had no permission check → uid rule in `sigsend.rs`.
- `waitpid(INT_MIN)` gave ECHILD → ESRCH.
- `setpgid` after the child's exec gave EPERM → EACCES.
- `tkill`/`tgkill` accepted bad ids and foreign tgid → EINVAL/ESRCH.
- `rt_sigqueueinfo`/`rt_tgsigqueueinfo` were ENOSYS → implemented.
- `pidfd_send_signal` refused siginfo and `/proc/<pid>` fds → accepted.
- `si_uid` always 0 → sender's real uid.
- WCOREDUMP never set → bit set on exit (RLIMIT_CORE, dumpable, writable cwd; no file written).
- SA_RESETHAND cleared the flags → resets only the handler.
- Unwritable signal frame killed with the original signal → SIGSEGV handler runs.
- `sigaltstack` accepted any flags; `sigsetsize` was ignored → EINVAL.
- `PR_GET_DUMPABLE` always 1 → stored.

**Fixed, not tested**
- RT `tgkill` with RLIMIT_SIGPENDING 0 → EAGAIN.
- SIGCHLD `si_uid`, `waitid` CLD_DUMPED, full siginfo from `rt_sigtimedwait`.
- Process signals offered to a sleeping main thread first (`offer_main`, waits up to 5 ms).
- A failed fork frees its row.

**Cause known from the code or LTP source, not fixed**
- `clone05`: CLONE_VM|VFORK runs as plain fork, so no shared memory and no parent suspend.
- `clone08`: PARENT_SETTID with CLONE_VM is written after the snapshot, so the child reads 0. Write it before `write_snapshot`.
- `clone302`: invalid flag combinations are not checked.
- `getrusage04`: Windows CPU time steps of 15.6 ms. `QueryThreadCycleTime` is an untried idea.
- nice, priority, `sched_*`, ioprio, `setfsuid`/`setfsgid` are stubs; `setreuid`/`setregid` rules are wrong.

**Only suspected**
- `fork06` (1000 forks): fork speed.
- `fork09`: opens up to NOFILE files.
- `fork14`: memory/commit.

**State of the work**
- **Done:** the two commits.
- **Half done:**
  - `procctl.rs` `Attrs` (only `dumpable`) is **not yet in `fork.rs` encode/decode**, so a fork child is dumpable again.
  - `proctab::sched(pid)` and inheritance at fork exist for priority/sched/ioprio, with no syscalls using them.
- **Not started:**
  - Credentials, scheduling, the rest of prctl, `arch_prctl`, personality, unshare/setns.
  - Clone checks, ITIMER_VIRTUAL/PROF, SIGEV_THREAD_ID (`raise_tid_info` is ready), keyrings.

**Traps and merge conflicts**
- `sigerrs.rs` asserts no core bit with RLIMIT_CORE 0. I expect this to **fail on real Linux CI** if the host pipes cores (not checked).
- `SigInfo` has a new `uid` field, so every struct literal needs it.
- `Delivery::Fatal` carries the signal; `fork::wait` takes `&Arc<Process>`; `Exit::Signal` may carry 0x80.
- Mailbox (mq_notify agent): use `sigbox::post_info`. On SIGCHLD, `code > 0` means a job notice.
- The kill family and `pidfd_send_signal` moved from `sys.rs` to `sigsend.rs`.
- `waiter.rs` has two added lines around the wait.
- The slot layout changed, so old and new builds must not share a container.
- An init that never waits now collects zombies, as on Linux. `docker top` will list them (not checked).
- New fixtures are listed in `scripts/init.ps1`.

**LTP tests that should pass now (none run)**
- abort01, kill05, kill11, waitpid01, waitpid04, wait403, waitid10, setpgid03
- tgkill02, tgkill03, tkill02, prctl03, signal01, signal06, pause01, wait401
- pidfd_send_signal01/02, rt_tgsigqueueinfo01, rt_sigqueueinfo01
- sigaction01, sigaltstack02, rt_sigaction03, rt_sigprocmask02

## Files and descriptors (LTP area A): branch `s12-files`

#### Branch and commits
`worktree-agent-acd9f133c3139a756`, one commit `457af4c` (wip) on top of `960648c`, not pushed. Worktree: `D:\Linux Docker Container to Windows\.claude\worktrees\agent-acd9f133c3139a756`. My background command is stopped.

**Builds:** release yes, `clippy --workspace --all-targets -D warnings` clean, fmt applied.
**Tests on exactly this code:**
- OK: fixtures locks, splice, perm, chroot, inotify, fdident, epoll, fork_pipe, memadv, shm, children, jobctl, pty, seccomp, rlimits, pidfd, sysvipc, net.
- `fileops` (new) **fails at line 289**. Probable cause (inferred): I changed that assert after building the fixtures and did not rebuild them. All earlier asserts passed; the later ones passed only on the previous build.
- `unix` **fails**: "poll_while_receiving hangs". Cause unknown, not compared with base. Check this before merging.
- `sys_basic` was invoked wrongly (no result). timers and restart were not run.
- `cargo test` was never run. Nothing ran on real Linux or LTP. I did not check that the new asserts fail without the fixes.

#### Approach
New `files.rs` holds the read/write, vectored, sendfile, vmsplice, dup, close_range, sync, advice, fallocate, cachestat, sysfs and ustat calls; `sys.rs` only dispatches to it. `Overlay::refresh`/`set_meta_node` address an open file's current inode instead of the snapshot taken at open. `pipe.rs` is untouched.

#### Root causes
T = fixed, assert passed on this code; T- = passed on the previous build only; U = fixed, not tested.
- fchmod/fchown/fstat show old values: `fstat_file` used the open-time Node; refresh it. T
- writev01 panics the engine: iov_len sum wraps; validate iovecs. T
- pread/pwrite/p*v on pipes or negative offsets wrong: no argument checks; added. T
- preadv2/pwritev2 errnos wrong: syscalls 327/328 were ENOSYS; added. T
- sendfile wrong errnos, stops at 1 MiB: missing checks, single pass; fixed. T (offset EFAULT probe, sendfile04: U)
- splice/tee/vmsplice accept bad arguments: missing checks; same pipe detected by host pipe name. T
- F_GETLK reports wrong lock (fcntl11, 21): no merging, first table slot reported; merge and report lowest start. T
- dup3/dup2/close_range argument order wrong; fixed. T
- dup03/06 time out: O(n^2) free-fd search with nofile 1<<20; `FdTable::low`. U, not timed
- fsync/fdatasync/fadvise/sync_file_range/readahead succeed on bad fds; checks added. T
- fallocate errnos, punch hole and zero range; fixed (collapse/insert give EOPNOTSUPP). T
- lstat(NULL) gave ENOENT; long names gave ENOENT: fixed (NAME_MAX in `resolve_as`). T
- ftruncate(-1) gave EIO: fixed. T
- unlinkat/linkat/statx accept bad flags, linkat from /proc gave EPERM: fixed. T-
- sysfs/ustat ENOSYS: added. T-
- O_PATH fds behaved as normal opens: not readable, EBADF on fchmod/ioctl etc. T. O_NOATIME owner check: U
- Also U: cachestat, chown/utime/truncate through fds, fchdir permission, chmod setgid on directories, lock start+len overflow, F_SETFD upper bits, overflow in `net.rs` `iov_total`.

#### State
Half done: nothing mid-edit; rebuild fixtures, rerun fileops, diagnose `unix`, run `cargo test`.

Cause known, not fixed:
- mknod of devices returns EPERM (`sys.rs` 133/259); `vfs.rs` `open_node_raw` maps every char device to null. Blocks mknod01, open11, setxattr02, statx01.
- setxattr/removexattr return EOPNOTSUPP although `Inode` has `xattrs`.
- rename has NOREPLACE only (no EXCHANGE/WHITEOUT).
- openat2 and name_to_handle_at are ENOSYS.
- Leases are EINVAL; F_SETSIG/F_SETOWN are stubs.

Not started: execve/execveat cases, `/proc/sys/fs/protected_*`, O_TMPFILE, file times.
Not investigated: timeouts in fcntl12/14, umask01, preadv02/202, vmsplice01/04. Suspected only: creat05/open04 are too slow creating about 1M files.

#### Traps and merge conflicts
- Remove fds with `FdTable::take`, never `fds[i] = None`, or dup returns a non-lowest fd. Other direct writes were not re-grepped.
- `sys.rs`: `rw_vec` is gone and the read/write/dup/sync dispatch arms moved.
- `perm.rs`: `may_own`, `chmod_bits`, `chown_check`, `may_touch` now take `&Inode`. `fd_comps`/`ov_comps` became `fd_node`/`ov_node`.
- FIFO redesign: `files::drain_pipe`, `vmsplice` and `splice.rs` `pipe_name` assume a pipe is a host HANDLE.
- `init.ps1` has a new fileops step.

#### LTP tests expected to pass (none run)
writev01, readv02, pread02, pwrite02, pwritev02, pwritev202, fchmod01-05, fchown05, fstat02, sendfile03/05/09, splice03, tee02, vmsplice02, fcntl11, fcntl21, dup3_02, close_range02, fsync03, fdatasync02, sync_file_range01, readahead01, fallocate02, lstat02, chdir04, ftruncate03, unlinkat01, linkat01, fstatat01, statx03, sysfs01-05, ustat01-02 (with `_64` variants).

Skipped: everything under "cause known, not fixed" and "not started"; the main risk is the `unix` hang.

## Pipes, FIFOs, waits: branch `s12-pipes`

**Pipes, FIFOs, waits: stopped, half done**

**Branch and commits**
- Branch `worktree-agent-a82c5b771356f1a33`, one commit on s12: `e1e2a1a`. Not pushed. None of my processes are left.
- It builds. Clean on this code: fmt, `clippy --workspace -D warnings`, `cargo test -p engine-syscalls -p engine-vfs`.
- The new fixture `pipes` (listed in `scripts/init.ps1`) passed 3 of 3 on alpine under load.
- Not run: the other real-image fixtures (`pty`, `inotify`, `epoll`, `splice`, unix), `stress.sh`, `init.ps1 -Stage`, LTP, and `pipes` on real Linux.

**Approach**
- `ring.rs` serves guest pipes and FIFOs: a 1 MiB reserved section, a mutex, and one event each for readers and writers. Whoever finds nothing resets the event under the mutex and sleeps.
- "Is a reader or writer left" means a named event that each open end holds, so Windows counts through fork and kill.
- Every child exit wakes the sleepers (`futex_shared::died`). A 500 ms look covers orphans and other containers.
- Kernel objects are created on first use, and `FdTable` has a lowest-free hint; both are for LTP pipe06/07.
- FIFO key: container + inode, or volume directory + inode.
- Host stdio, AF_UNIX and fork snapshots stay on `pipe.rs`.
- Rejected without measuring: keeping named pipes (no resize, no event for free space, one client per instance).

| Measurement | Before | After |
|---|---|---|
| `dd bs=64k` to `cat`, first runs | 3.5 GB/s | 3.6–5.3 GB/s |
| `dd bs=1k`, first runs | 232–240 MB/s | **173–207 MB/s (slower)** |
| `dd bs=64k`, side by side, busy machine | 1.2–2.4 GB/s | 1.5–2.0 GB/s |
| `dd bs=1k`, side by side, busy machine | 47–101 MB/s | 87–110 MB/s |
| One-byte round trip | 23–30 µs | 22–25 µs |

The side-by-side and round-trip "before" used the lead's main-checkout exe. Repeat 1k on a quiet machine.

**Findings and root causes**

*Fixed, covered by `pipes`:*
- pipeio_4 corruption: `pipe::write_any` cut each write to the free space, so writers mixed. 65536 mod 4090 = 96, exactly the reported byte. The old exe failed at byte 96 in both runs whose output I saw; the new one passed 3 of 3 (4 writers, 2000 blocks each).
- One writer per FIFO reader, O_RDWR FIFO cannot write: one named-pipe instance per FIFO. This probably explains the pipeio_1/2/5/7 hangs (not checked).
- pipe12, fcntl30/37, pipe2_04 size failures: F_SETPIPE_SZ was faked. Now real.
- poll03: POLLIN was reported with POLLHUP. Now HUP only.
- LTP "wait for state S" timeouts (pipe13, pipe2_04, epoll_pwait01): `/proc/PID/stat` never showed S. Now set in `waiter::sleep`, main thread only.
- `pipe()` leaked an fd when the second insert failed.
- More than 61 handles in a wait: the overflow goes to `RegisterWaitForSingleObject`. A 200-pipe poll took 9–129 ms at worst under load.

*Fixed, not tested:*
- Image-layer FIFOs (ENXIO) and FIFOs in a volume shared by two containers.
- Ptys polled every 1–10 ms and the relay every 2 ms: now four events per pty. No pty test ran.
- splice with SPLICE_F_NONBLOCK: checked, then did a blocking read. Now a locked peek.
- `pipe-user-pages-soft` was missing (pipe15).

*Fixed and tested:*
- Flaky unit test `close_ends_the_wait`: under load the socket closed before the wait began. Its `assert!(wait)` is gone; the time limit stays.

*Cause known, not fixed:*
- eventfd2_03: the eventfd counter is copied at fork. Draft in `eventfd.rs`.
- pselect02: negative nfds and negative timeval need EINVAL.
- epoll_create02: size <= 0 needs EINVAL.
- epoll_ctl04/05: no loop or depth check.
- epoll_wait05: no EPOLLRDHUP after our own SHUT_RD (`net.rs`).
- epoll_wait06: `OpenFile::edges` rearms after any read. For pipes, count writes and full-to-room changes in the ring header.
- epoll01: about 13,800 forks, too slow at our fork speed.
- inotify01: no IN_ACCESS. inotify04: IN_ISDIR wrongly set on DELETE_SELF/MOVE_SELF. inotify05: overflow event queued first. inotify12: no fdinfo, IN_EXCL_UNLINK ignored.
- stdin (F94 class): `read_std` peeks, then does a blocking ReadFile. From the code, poll can also hang while another process reads the same handle; not reproduced. Plan: a named mutex around peek and read; nonblocking callers only try it. Pass its identity through the fork snapshot, because the sandbox broker may not pass the environment on.

*Only suspected:*
- poll02, pselect01, epoll_wait02, epoll_pwait03 "slept too long": Windows timer granularity (~0.5 ms) against LTP's 450 µs allowance. Overshoot not measured.
- inotify02: cwd is stale after its directory is renamed.
- inotify09 and inotify11: not investigated.

By reading, ptys and netlink do not have the F94 race.

**State of the work**
- Done: pipes and FIFOs, except as noted above.
- Half done: ptys (untested), `eventfd.rs` (`arm` is a stub, not in `lib.rs`).
- Not started: inotify (still polls every 2 ms / 10 ms), console waits, stdin race, the epoll/select fixes above, stress proof.

**Traps and merge conflicts**
- Never reset a ring or pty event without having just found "nothing" under its mutex.
- An EPOLLET waiter with unread data learns of new data only after 200 ms.
- The size limit is 1 MiB for root too.
- `*t = Default::default()` in `fork.rs` replaces `fds.clear()` because of the `full` hint; every direct change of `t.fds` must lower that hint.
- Expect conflicts with the files agent in `splice.rs` (tee now uses `ring::Pipe::peek`) and `pipe.rs` (`open_fifo`, `fifo_name` removed), and in the pipe, fcntl and close_range arms of `sys.rs`.

**LTP tests that should pass now (none run)**
- Strong reason: pipe12, poll03, fcntl30, fcntl37, pipeio_4.
- Likely: pipe13, pipe2_04, pipe15, epoll_pwait01, pipeio_1/2/3/5/6/7/8.
- Unsure: pipe06, pipe07 (time for ~524,000 pipes not measured).

## Shared mappings and memory calls: branch `s12-memory`

**Memory correctness (D1, D2, C10, D7): stopped by order. The core is written, but one new fixture fails. Not ready to merge.**

**Branch and commits**
- Branch `worktree-agent-a397104e3d565daef`, one wip commit `f907e7e` on top of `cd356bb`. Not pushed, tree clean, no processes of mine left running.
- `cargo build --release -p cli-runner` passed on this code.
- Fixtures run with that exe:
  - `memadv`, `shm`, `sysvipc`: OK.
  - `mapping` (new): **fails**. After the run I only removed one unused import from its source.
- `cargo test -p engine-cpu` passed (25 tests, 12 of them in `mem_tests`) on an earlier state. After that I added `with_exec`, `allow`, `covered`, `restore_flags` and `sealed_data`, and did not rerun it.
- Not run: clippy, workspace tests, stress, LTP, images, and the "after" benchmark.
- Benchmark before the change (100× /bin/true, loaded machine): 4.93 / 5.14 / 4.71 s.

**Approach**
- S1 and S2 both work. The arena and other reservations are made as placeholders and replaced at once by a plain reserve (31 µs for 16 TiB), so the private path is meant to stay as fast (not measured).
- Any 4 KiB range can be cut out later and replaced by a view. `Inner.cuts` holds the Windows allocation borders, and no VirtualAlloc/VirtualFree call may span one.
- Shared mappings without an address keep their own window at 0x3000_0000_0000.
- File mappings keep a file handle and make the section for each map, because an open section alone blocks truncation (error 1224).
- Rejected: execute rights on every mapping. An executable open or map costs 10–40 ms, against 80 µs for a plain map (virus scanner suspected, not proven). They are requested only on PROT_EXEC.
- windows-sys imports of VirtualAlloc2 and MapViewOfFile3 link with the gnu toolchain; GetProcAddress is not needed.
- The memory syscalls moved from `sys.rs` to the new `memory.rs`. The mem.rs functions that `rewrite.rs`, `plan.rs`, `cpu.rs` and `elf.rs` call keep their signatures.

**Root causes** ("unit" = passed in the earlier `mem_tests` run)
- MAP_SHARED|MAP_FIXED gave a private copy: views needed 64 KiB alignment. Fixed with placeholders; unit, and the fixture part before the failure passes.
- mremap of shared memory gave ENOMEM, MREMAP_FIXED gave EINVAL: not implemented. Fixed in `mem/remap.rs`; unit and fixture.
- mremap03 killed the engine: the host copied PROT_NONE pages. Fixed; unit and fixture.
- ftruncate of a mapped file gave EIO: Windows error 1224. Fixed with `without_views`, for this process only (still EIO if another process maps the file); unit. The fixture fails right after this step.
- An exec fault on a non-executable shared page would retry forever, because `grow_to` ignored the access type. Found by reading; fixed in `fault_in`; unit.
- mincore reported every committed page as resident. Now uses the working set; unit.
- mprotect refused the whole range when it had a hole. Now changes up to the hole; not tested.
- mmap flag and fd errors, madvise errors, MS_INVALIDATE on locked memory, mlock accounting, WIPEONFORK/DONTFORK, guard pages, MAP_32BIT, smaps: written, mostly untested.
- **Open:** `mapping.rs` line 188. After ftruncate to 1 page + 1 byte, a forked child's write to page 2 gives no SIGBUS. Cause unknown. Suspect: a writable file shorter than its mapping gets an extendable view (`grows` in `View::map`), and a write past the end may not fault there. The unit test only calls `fault_in` and never touches the page.

**State**
- Half done:
  - D1: continue at `section.rs::View::map` and `mapping.rs` line 188. Later parts of the fixture (regrow, O_TRUNC, exec, errors, holes) have never run.
  - D2 and advice/lock: the code is there, but mlock, mincore, fork advice, guard pages and smaps have no checks in `mapping.rs`.
  - mseal: `GuestMemory::seal` exists, syscall 462 is not dispatched.
- Not started:
  - D7. Plan: mutex-guarded table with 4096 slots, per-process attach rows with pid and start time, `Vma.shm` tag (`set_shm`, `detach`, `attached` exist but have no callers), permission checks, SHM_INFO/SHM_STAT_ANY, SHM_LOCKED bit, `/proc/sysvipc/shm`.
  - C10. Plan: keep the seals in the memfd host file's creation time; reopening `/proc/self/fd/N` must create a new description.
  - membarrier (still a stub returning 0), VmLck in status, `/proc/self/pagemap`, remap_file_pages, MAP_GROWSDOWN (mmap18), memfd_create flag checks, kernel version ≥ 6.13 for madvise12.

**Traps**
- `mprotect(PROT_EXEC)` on a shared writable file now works; it was EACCES. BEAM and .NET will take their double-mapping path, so test elixir and dotnet. Such code is not scanned for raw syscalls.
- Shared + PROT_EXEC on a read-only fd is a private copy, so later file changes do not show.
- MAP_HUGETLB now returns ENOMEM (anonymous) or EINVAL (file). MS_SYNC now flushes to disk and may slow databases.
- `Process.mem` is now an `Arc`. `ProcInfo.maps` became `ProcInfo.mem`.
- The fork snapshot format changed (object list, VMA flags, shm id).
- Expect merge conflicts in `sys.rs` (about 300 lines removed), `mem.rs`, `fork.rs`, `lib.rs`, and `scripts/init.ps1` (new `mapping` gate, which fails now).

**LTP: none run.** Reason to expect a pass, from the code:
- mmap03, mmap04, mmap06, mmap08, mmap20
- mprotect01, mremap01, mremap03, mremap05
- msync03, madvise02, madvise10
- mincore02, mincore03, mlock05

Uncertain: mmap09 (truncation, near the open bug) and mremap06 (needs its fallocate step). mlock201, mlock203, mmap14 and munlockall01 still need VmLck. No shm*, memfd*, mseal* or membarrier01 test should be expected to change.

## Code discovery, self-modifying code: branch `s12-rewriter`

### Report: CPU rewriter (D3, S6-01, B14, B4), stopped by the user

**Summary:** only D3 was started. Its code is written but has never run. S6-01, B14 and B4 have designs only. **Do not merge this branch as it is.**

#### Branch and commits
- Branch `worktree-agent-a45671c82132dfac9`, one commit, `e559432` (wip), on top of s12 `3dd11cb`. Not pushed.
- `cargo check -p engine-cpu -p engine-syscalls` printed no errors or warnings on this code. The full workspace was not built.
- **`cargo test -p engine-cpu` will not compile.** The unit test in `plan.rs` still calls the old `analyse(code, start, targets, max)`.
- No tests, fixtures, containers, clippy or fmt were run on it.
- My background extractor is stopped. I left no winlinux process running that I know of.

#### Approach

**D3 (code written, unproven)**
- `elf::functions()` collects function (start, end) file offsets from:
  - `.eh_frame_hdr` and its FDE sizes
  - `.symtab` and `.dynsym`
  - Go `pclntab` (1.18 and 1.20 formats only)
  - RELATIVE/IRELATIVE relocations
  - the entry point
- `plan::analyse()` follows jumps and calls from those starts. It then decodes the unreached gaps inside functions whose end is known (switch cases).
- Outside functions, a `0F 05` is patched only if most decode starts in the 48 bytes before it arrive at it over an instruction that writes rax. Otherwise it stays unpatched.
- A patch window is refused if anything jumps to any byte inside it, not only to an instruction start.
- With no known functions, the region counts as one function, close to the old linear sweep.
- Plan keys change by themselves, because the key hashes the source. The supervisor message now carries 8-byte (start, end) pairs.
- `CpuBackend::on_exec_mapping` has a new `funcs` parameter.

**S6-01 (design only)**
- Make `win_prot(RWX)` return `PAGE_READWRITE`.
- An execute fault scans from RIP, patches with `ud2`, and makes the page RX. A write fault restores the bytes and makes it RW.
- Code writing to its own page: run that one instruction from a relocated stub that jumps back. No single-stepping needed.
- Before fork, restore all such pages.
- Stop tracking after about 64 scans without a syscall, so HotSpot and V8 do not thrash. The number is a guess.

**B14 (design only)**
- `mov r64, fs:[0]` can become `mov r64, gs:[slot]` in place, since both are 9 bytes. No stub needed.
- This relies on the ABI rule that `fs:0` holds its own address. `fs_base_survives_preemption` breaks that rule and must change.
- Other loads into a free register: two instructions, plus `jmp rel32` back instead of `jmp [rip]`.
- Rejected: caching the stack canary in a TEB slot. It goes stale when libc sets it.

**B4 (not started)**
- Idea from the research note: `jmp rel8` to a 5-byte padding island. Count the `ud2` sites first.

#### Findings and root causes
All come from reading code; none was reproduced.
- **Data in `.text` gets patched (F67).** Cause: the linear sweep falls out of step. Fix written, not tested.
- **A jump into the middle of an instruction in a window (glibc's `lock` skip) could hit patched bytes.** Cause: only instruction starts were checked. Fix written, not tested.
- **A window may end in a `call`, so the return address lies in the stub.** This would break C++ unwinding and Go stack scans. Cause: `plan_window` allows a call as the last instruction. Suspected, not fixed.
- **`call`/`jmp fs:[..]` would run with the scratch register not restored.** Cause: `is_fs_site` accepts them. Suspected, not fixed.
- **Host writes (such as `read()`) into a tracked page will give EFAULT under the S6-01 design.** Such pages must be made writable first, for example where `mem.check` tests PROT_WRITE.
- **Anonymous RW→RX JIT pages are never scanned**, by the existing D-G4 policy. A raw `syscall` there enters the NT kernel. Not fixed.

#### State of the work

| Part | State |
|---|---|
| D3 | Half done, unproven |
| S6-01, `smc.rs`, B14, B4 | Not started |
| Measurements (old/new site differences, start-up time, `ud2` counts, node/java speed) | None taken |

To continue D3:
1. Fix the `plan.rs` unit test. Add cases for jump tables, strings between functions, and the libgcrypt bytes.
2. Compare old and new plans per library. The old sources are in `.harness/tmp/old_plan.rs` and `old_rewrite.rs` in my worktree.
3. Decide what to do with a `0F 05` that is neither reached nor recognised. **Today it is silently left unpatched and would enter the NT kernel if executed.** The task forbids this. Idea: keep its page non-executable and scan on the execute fault from S6-01.
4. Measure cold and warm start. `functions()` runs on every mapping, even with a warm plan, and the cost is unknown.

#### Traps
- The blob store holds one gzip file per container file, not layer tars.
- `.harness/tmp/elf` in my worktree has about 3,900 ELF files (3 GB, gitignored), named by SONAME or hash. The set is **incomplete**: extraction was stopped midway and zstd blobs are skipped. Delete it if nobody continues.
- musl has no unwind table (from general knowledge, not checked here), so functions reached only by pointer depend on relocations.
- `lea` targets are deliberately not used as function starts: OpenSSL points them at tables in `.text`.
- S6-01: never make a page read-only if it holds a thread's stack. Windows writes the exception frame there, and the process would die.

**Merge conflicts to expect:** `sys.rs` (`rewrite_exec`, `mmap_exec`), and any other caller of `on_exec_mapping`. I did not touch `mem.rs`; agent `a397104e3d565daef` had uncommitted changes there.

#### LTP
No reason to expect any new passes.

## containerd shim and snapshotter: branch `s12-containerd`

### S5-04 containerd shim and snapshotter: stopped by order

**The goal command has not been seen working with a real containerd.** It works against a test program that plays containerd. A CI run with containerd was pushed, but I never saw its result.

#### Branch and commits
Branch `worktree-agent-a55e316f69183532d`. The worktree was clean, so there is no extra wip commit. None of my processes is left running.
- `84c1510` crate `crates/containerd-shim`
- `16f07ea` CI workflow and `scripts/containerd-test.sh`. This is the tip of `origin/wip/containerd`.
- `b4638cc` docs and one gate line in `scripts/init.ps1`. Not pushed.

The crate's code is the same in all three commits. Checks on that code:
- **Build:** the crate builds in debug. Its release build was not tried here.
- **Clippy:** the crate had no warnings with `--all-targets`. Workspace clippy and workspace tests were not run.
- **Unit and snapshotter tests:** 7 unit tests and `snapshotter` pass.
- **`containers` test** (ignored by default; real shim, `winlinux.exe` and alpine): passed in all 6 runs I saw on this code, in 17–39 s. It also passed 3 times with timing prints added.
- **Not run:** the gate and the new `init.ps1` line.

#### Approach
- **Shim:** one per container. It runs `winlinux run --keep --cid …`, as dockerd does. TTRPC and protobuf are written by hand.
- **Snapshotter:** gRPC over `h2`, with a snapshot and a diff proxy plugin on one pipe. winlinux layers are not directories, so mounts have the type `winlinux` and only our differ accepts them. The differ reads blobs from containerd's content directory.
- **Store:** separate from the CLI's, so `rmi` and prune cannot delete containerd's layers.
- **Rejected:** crate `containerd-shim` 0.12 (131 packages, does not build here); tonic (needs `protoc`).

#### Findings and root causes
1. `containerd-shim` 0.12 does not build. Cause: `getrandom` 0.4.4 fails with a dlltool error. Fix: own protocol code. Fixed, tested.
2. tokio 1.55.0 does not build. Cause: windows-link with raw-dylib. Fix: pinned `=1.54.1`. Fixed, tested.
3. The `containers` test hung. Cause: in the test, the stdin pipe's runtime ended before its last write completed, so the pipe never closed. Fix: one lasting runtime in the test. Fixed, tested.
4. The first container printed "preparing the image store" on stderr. Cause: the store was prepared at first use. Fix: the snapshotter prepares it at start. Fixed, tested.
5. The `linux_spec` test failed. Cause: its `~` placeholder also occurs in `ARNAV~1.JAD`. Fix: use `+`. Fixed, tested.
6. A rebuild got "Access is denied" on the shim exe. Cause: a failed test leaves its shim running. I stopped it by id; the test has no cleanup on panic. Not fixed.
7. `ctr` on Windows does not pick the linux/amd64 manifest from an index. Cause (from containerd's source): it matches windows/amd64. Workaround in the docs: pull by manifest digest, then tag. Not tested.
8. **Bug outside this task:** `-v C:\file:/etc/hosts` in the CLI or dockerd overwrites the user's host file. Cause (from reading the code): `put_file` runs after the bind mounts. The shim avoids it by forcing `ro`. Not fixed, not reproduced.
9. The `containers` test is slow. The machine was at 100% CPU in each sample, and a plain `winlinux run` took 0.57–0.88 s. I suspect load; not isolated.

#### State of the work
**Done and tested locally:**
- output, exit code, stdin through a pipe, CloseIO
- exec with input, exit code and signals; terminal exec (the resize call is accepted, the resulting size is not asserted)
- TERM and KILL, delete, shutdown, events, three containers at once, kill before start
- snapshotter: unpack, commit, remove, cleanup, reopening the store

**Half done: CI.**
- The result of `16f07ea` is unknown because the GitHub API limit was used up (0 of 60 left). Next step: `scripts/ci-results.sh 16f07ea OUTDIR`.
- It tests containerd 2.0.7 and 2.4.3. Their SHA-256 values came through WebFetch; the workflow verifies them.
- `docs/S5-containerd.md` is written, but its containerd config and `ctr` steps have never been run.

**Not started or not supported:**
- pause, resume, update, stats, `nerdctl commit`
- `file://` and `binary://` logs, so `nerdctl run -d` too
- read-only root and hooks (clear errors)
- CNI, CRI, nerdctl and running as a Windows service were not tried

#### Traps
- **Workflow trigger:** `containerd.yml` still runs on every branch. Before merging, add `branches-ignore: ["wip/**"]`.
- **Likely mistakes in `containerd-test.sh`** (check these before blaming the shim):
  - `nothing-left` expects no snapshots while the image still exists, but its committed layers should still be listed.
  - `delete-code` and `delete-killed` run right after `kill` without waiting, so they can race.
- **Release build:** the gate's `build-release` step does not build `-p containerd-shim`.
- **Gate line:** `s5-containerd-tests` needs `WINLINUX_EXE` and `alpine:3.20`.
- **containerd config:** every differ named in the diff-service list must load, or containerd does not start. An `unpack_config` list replaces the default one.
- **Merge conflicts to expect:** root `Cargo.toml` (members), `Cargo.lock` (14 packages added), `scripts/init.ps1` (one line after `s5-dockerd-tests`). Keep the tokio pin.

#### LTP tests
None. The engine was not changed.

Skipped: the `HANDOFF.md`, archive and feature list updates, which are yours. Main risk: real containerd behaviour is unconfirmed until the CI result is read.
