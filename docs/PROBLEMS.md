# Open problems of batch 3 (list of 2026-12-26)

Order of work (the user, 2026-12-26): **list all problems, one research card each, choose the solutions, then solve in parallel.** No code for a problem whose card is not complete.
A card has: cause and how it is known (measured, read in a source, guess), who else uses it, solution with files, risk, check. Cards stand below the list, at most 12 lines each.
State: `research` (no complete card), `card` (ready to build), `built`, `Windows` (needs a run there), `no` (not worth it, with the reason).

## A. Images that do not run (first)

| # | Problem | Seen in | State |
|---|---|---|---|
| P1 | `clone` with CLONE_VM but without CLONE_THREAD or CLONE_VFORK gives the child a copy of the memory | `lsan`; every program built with ASan or LSan, at its end: it hangs | card: next batch, alone |
| P2 | Packet sockets without TPACKET_V3, PACKET_TIMESTAMP, PACKET_FANOUT, SOCK_DGRAM | `suricata`; `tcpdump -i any` | V3, TIMESTAMP and larger rings built: `suricata` passes on Windows (run 51980904449); the rest later |
| P21 | A capture ring above 256 MiB is refused | `suricata` (run 51971465259) | built; `suricata` passes on Windows (run 51980904449) |
| P3 | No io_uring | `iggy` and TigerBeetle, which have nothing to fall back on | built (`302ff1e`): `iggy` passes on Windows (run 51971465259). TigerBeetle not run |
| P4 | Files that /proc and /sys lack: `sys/kernel/arch`, `cache/index*`, `smaps_rollup` and fields of smaps | `filebeat`, `openvino`, `ravendb` and others read them; none is known to fail for it | built (`0270b00`, `48448da`, `4e0aafb`) |
| P5 | `fwait` beside a system call: 652 of 9072 calls in Plex were not patched | `plex` | built (`c93d630`) |

## B. Wrong behaviour that a program can meet

| # | Problem | Seen in | State |
|---|---|---|---|
| P6 | SA_RESTART restarts a call that has SO_RCVTIMEO with a fresh limit; Linux gives EINTR | by reading | built (`78b10b5`), with accept() on inet that ignored SO_RCVTIMEO |
| P7a | A descriptor in a unix datagram that nobody read stays open after the receiver's close, until the sender ends | `unix_peers`; probe 14 of 200 | built (`693cd35`): 22 of 200 before, 0 after |
| P7b | Datagrams of two senders change places | `unix_peers`; probe 18 of 200 | built (`a38e1b3`): 16 of 200 before, 0 after |
| P7c | epoll misses the edge of a datagram on top of unread data | `unix_peers`, 1 of 14 runs under load | built (`8093158`); cause confirmed by its unit test, 7 of 10 before, 0 of 200 after |
| P7d | A forked child in read() on a bound datagram socket is not ended by a signal (`bb20cbf` claims it) | probe, 4 of 4 | no fault of ours: same cause as P14 A, 30 of 30 with the corrected Wine |
| P7e | FIONREAD counts 28 bytes too many for each further message; a non-blocking sendto() gives EAGAIN if the receiver gets no CPU for 20 ms | by reading; once in a unit test | built (`693cd35`, `213edc5`) |
| P8 | A wait whose timer is signalled too early spins until its deadline and sleeps through wake-ups | `epoll` under Wine, 5 of 6 runs | built: Wine's `server/timer.c`, and a unit test for Windows |
| P9 | F187: a child that got a signal at its start shows as R while it sleeps | measured: 30 of 30, Linux 0 of 30 | built (`b20734a`); fixture `procview` |
| P10 | **a** PTRACE_ATTACH to a stopped process never reports a stop: `strace -p`, `gdb -p` hang. **b** no hardware watchpoints (EIO). **c** seccomp filters hold for all threads; no TRACE, no USER_NOTIF | a measured, 6 of 6; b LTP ptrace08 to 10 | a: built (`4b2ba8e`); b: later; c: no |
| P11 | **a** Other processes see a process with threads as one with a single thread. **b** /proc may list a process 0. **c** small: script nesting off by one, `thread-self/status` shows the leader's ids, CPU clock of another process | a, c measured; b by reading | built (`dee1d80`, `e104012`, `2239963`, `b284522`, `d3773aa`); that the CPU clock runs is shown only on Windows (`timers`) |
| P19 | A `syscall` right behind the headers of an ELF without section headers is not patched | `conform` under Wine (hung); its gate step on Windows never ran with this part | built (`90b734f`) |
| P20 | A tracer that is init is told twice of an adopted child's end before the end of the child's parent | fixture `ptrace`, 40 of 40; Linux 300 of 300: one before, one after | research: order read, solution open |
| P12 | LTP: connect02, epoll01, fcntl14, fork14, futex_cmp_requeue01, inotify09, ioctl_ns06, kcmp03, name_to_handle_at03, prctl10 | LTP, 10 tests | no: nothing to build |

## C. The engine under Wine: what stops its use as a test here

| # | Problem | State |
|---|---|---|
| P13 | Memory: mapping, shadow, sysvipc, unix, overflow, rlimits, gostack, sparse, conform, futex_ops, vdso | built (`3c01c59` to `cc87211`): 45 of 59 fixtures pass, 11 listed in `wine.txt` |
| P14 | Signals and processes: arch, signals, sigstress, forksig, jobctl, ptrace, timers, children, sleeps | built (`3c01c59` to `cc87211`): 45 of 59 fixtures pass, 11 listed in `wine.txt` |
| P15 | Network: inet and net (Wine has no SIO_TCP_INFO: measured for inet), netdiag, packet, mqueue; sockets (this kernel has no IPv6) | built (`3c01c59` to `cc87211`): 45 of 59 fixtures pass, 11 listed in `wine.txt` |

## D. Needs a run on Windows

| # | What |
|---|---|
| P16 | Batches 2 and 3: the full run [52007453549](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/52007453549) (`1f3af68`, 2026-12-26 20:56 UTC): LTP, containerd and 20 of 20 images green, gate 186 of 187, red by P43 |
| P43 | `socktimeo` in the gate: a `recv` that a signal ends came back after more than 900 ms, not 100 | **cause not known**, not seen again: 73 of 73 on Windows, 21 of 21 under Wine. The fixture tells the missing facts if it comes back |
| P17 | Batch 3: everything built since `9bec4a8` (unix sockets, netlink, TCP_CORK, credentials in /proc, Plex, dockerd, io_uring, P9 to P11), 14 new images; the arm64 truth is recorded |
| P22 | Half of the images of run 51971465259 have no result: the machine did not end the step in 45 minutes | **cause not known**, did not come again in run 51980904449 with the same ten images; `sweep-watch.sh` reports it if it does |
| P23 | `openvino` compares with 0.001 what new Intel processors calculate in bf16 | a fault of the test: Linux itself gives 129 of 200 here. Corrected, recorded again |
| P18 | Two questions to Windows: does draining a socket before its close save the answer; who may bind `[::]:P` twice |

## Order of building (chosen 2026-12-26)

1. **Now, side by side, no shared files:** the Wine patch (P8, P13, P14, P15); unix sockets (P7a, b, c, e, then P6 once Linux is recorded); packet sockets V3 and /proc, /sys (P2, P4).
2. **As soon as one of the three is done:** P9, P10a, P11a, b, c (one worker: `proctab.rs`, `run.rs`, `exit.rs`, `sigbox.rs`). Then io_uring (P3).
3. **Alone, in a batch of its own:** CLONE_VM (P1), because it changes fork, wait and exit for every program.

Each goes in only after its test failed before and passes after the change, in the engine under Wine where that can run it.

## Cards

### P15: network fixtures under Wine
- **Cause:** `inet`: we learn from `SIO_TCP_INFO` who closed first (TIME_WAIT); Wine has it not (measured: `unimplemented ioctl _WSAIORW(IOC_VENDOR, 39)`). `sockets`: errno 97, this container's kernel has no IPv6
  (measured: no `/proc/net/if_inet6`). No `eth0`: Wine's `GetAdaptersAddresses` fails without `/proc/net/ipv6_route` (measured; one change in its `nsiproxy.sys/ip.c` gave the adapters).
  `net`: Wine's server turns a UDP bind to an adapter's address into one to every address (its `server/sock.c`, `bind_to_interface`: read, not measured to be line 670). `netdiag`: `SIO_UDP_CONNRESET` is a stub in Wine (read).
  `packet` (no frames) and `mqueue` (a count of 0 instead of 1, once a hang): **not known**.
- **Images, found 2026-12-26:** under `--network bridge` every UDP answer seems to come from the gateway, 172.30.0.1 (`knot` fails here, passes with `--network host`; `s3-net-bridge` passes on Windows). Wine 9 has no TCP_KEEPIDLE (ENOPROTOOPT), on which `tdengine` gives up; dozens of recorded images set it, and `pihole`, `gitea`, `mssql` pass on Windows with it.
- **On Windows:** all six pass in the gate of `f82f431`, so the engine is not at fault as far as is known.
- **Solution:** take the `nsiproxy` change into `scripts/dev/wine-fs.patch`; list the others in `tests/truth/wine.txt` with these reasons. No change of the engine.
- **Risk:** none for the product. **Check:** `ip a` in Alpine under Wine shows `eth0`. **Verdict:** build with P13 and P14, whose changes touch the same patch file.

### P6: SA_RESTART with SO_RCVTIMEO or SO_SNDTIMEO
- **Cause** (read): `set_restart` (`signal/mod.rs`) knows only the number of the call; Linux does not restart where a limit is set (signal(7)). Who: read, recv, accept, send on unix and inet sockets, in programs with periodic signals.
- **Solution:** a mark per thread "this wait had a socket's limit", cleared in `begin_call`, set by `Unix::deadline` (`net/unix.rs`) and `Sock::block` (`net/mod.rs`), read in `set_restart`. Not for every deadline: a tty read with VTIME must restart.
- **Risk:** low to medium. **Check:** a fixture with a repeating SA_RESTART timer on recv, send, accept (unix, inet), connect and a tty read, recorded on Linux first.

### P7: datagrams to a named unix socket (all `net/unix.rs`, one worker; seen under Wine, in our own code)
- **a, cause** (read, fits 14 of 200; a plain pipe 0 of 200): `Pump::start` loops `while !stop`; if close() comes before the thread runs first, the first pipe instance goes with the message in it and `discard` never sees it. **Solution:** take that instance before
  the loop may stop. Risk low. Check: bind, send a file, close at once, 200 times.
- **b, cause** (read, fits 18 of 200): each sender has its own pipe and reader thread, and whichever runs first queues first. **Solution:** a send time in the header; the receiver empties all senders' pipes under the queue's lock and sorts. Risk medium: every datagram
  goes through it. Check: two senders in turn, 200 times. Matters to log and notify sockets.
- **c, cause** (read, not measured): `Epoll::collect` (`fs/events.rs`) reads the edge counter, then registers; what comes in between is told to nobody. Pipes and eventfds look again (`arm_writes`), unix sockets do not. **Solution:** the same look, about 2 lines.
  Risk low. Check: a unit test that sends between the two steps; it settles the cause too.
- **e:** count the payload in `Link` for FIONREAD; keep one spare pipe instance for senders (with a). Risk low. Check: 3 messages, then FIONREAD; the unit test under load.
- **Not built:** the limit of 11 waiting datagrams, EPERM for a sender to a socket that is connected to another (no program known). A child that holds a socket it never read serves its name only from its first use: touches fork, goes alone.

### P13: memory fixtures under Wine (nothing found that is the engine's fault; they pass on Windows)
- **W1** (shadow, sysvipc, unix): Wine keeps a byte for each reserved 4 KiB page, so our 16 TiB of reservations hold 4 GB (measured). Solution: no table for ranges that are all zero (its `virtual.c`, about 60 lines). Risk medium, it is the lookup of VirtualQuery.
- **W2** (mapping): Wine wants 64 KiB steps from NtMapViewOfSectionEx with MEM_REPLACE_PLACEHOLDER too (measured). Solution: pages, 1 line.
- **W3** (conform): a fault without a usable stack ends in exit code 0 (measured). Solution: end the process with the exception's code, about 7 lines.
- **S1** (sysvipc, gostack's hang): after a signal the thread stays in the handler's path (measured); belongs to P14.
- **vdso**, perhaps **rlimits**: ProcessCycleTime gives 0 in Wine (read). Solution: the CPU clocks at the TSC's rate, about 20 lines. Settled by printing clocks 2 and 3 once.
- **gostack, overflow:** no private namespaces in Wine, so no sandbox, and `watch_faults` does nothing without it (read; the stub is measured). **sockets:** no IPv6 here (measured). **sparse:** FSCTL_SET_SPARSE does nothing in Wine (read).
  Solution for all four: a line in `tests/truth/wine.txt`. **conform@profile:** `truth.py engine` gives the program a wrong name (measured); 1 line.
- **Not known:** conform hangs after a second exec of an ELF without sections. Settled by `strace -f` on the hung child: a raw exit(5) means that its `syscall` was not patched, which would be ours.
- **Who else:** no product code changes. **Check:** `wine.sh setup` from nothing, then all fixtures once. State: W1 to W3 are written and tried (shadow, unix, mapping pass), not in the repository.

### P8: a timer that is signalled at once
- **Cause** (read; fits what was measured): `timer()` in `waiter.rs` has one auto-reset timer per thread. If something else ends a wait, the timer fires later and stays signalled. Setting it again clears that on Windows: "When a timer is set, it is canceled
  if it was already active, the state of the timer is nonsignaled" (Microsoft, Waitable Timer Objects). Wine's `server/timer.c`, `set_timer`, clears it for manual-reset timers only. So no fault on Windows.
- **Solution:** the same line for all timers in Wine, which needs `wineserver` built too. **Not chosen:** a guard in `sleep_or_look`, as every blocking call would change for something Windows does not do.
- **Check:** timer to 1 ms, end the wait by an event, wait 5 ms, timer to 3 s, wait with limit 0: must time out. As a unit test of `waiter.rs` it runs on Windows too and proves the sentence above.

### P14: signals and processes under Wine
- **A** (arch, signals, sigstress, P7d, sysvipc, gostack's hang): our own `wine-fs.patch` is wrong (measured). `init_handler` asks for the TEB through `pthread_getspecific` while FS is still the guest's, gets a wrong one, and Wine ends the thread that SuspendThread
  meant. Solution: take the TEB from the signal stack, and a barrier around `wrfsbase`. Written and tried: the three pass, `signals` 4 of 4.
- **B** (jobctl, forksig, children): the same page table as P13 W1, filled anew in each process: restoring a fork child took 235 ms, with the change 2 ms (measured). Two solutions exist (wmem: no table; wsig: one shared empty table); take wsig's, it is the smaller one,
  and add W2 and W3. All three fixtures pass with it.
- **C** (timers): QueryThreadCycleTime and ProcessCycleTime are stubs in Wine (read). Solution with P13 vdso; `kernelbase.dll` would have to be built, so first a line in `wine.txt`.
- **D** (ptrace): **cause not known**; 3 of 3 failed before B, 2 of 2 passed after it. The order of the reports to `wait(-1)` decides: if the end of the vfork child comes before its event 2, the fixture counts wrongly; if not, a report to init is lost, which would be ours.
  Settled by printing each `(pid, status)` with the slow Wine, and by asking Linux whether that order occurs.
- **E** (sleeps): Wine's server rounds to whole milliseconds (read). A line in `wine.txt`.
- **Also:** `cpu_tests` and `mem_tests` crash now and then under the stock Wine that `cross.sh test` uses (seen: 1 of 6). After A they should run in the patched one.
- **Risk:** none for the product. **Check:** `wine.sh setup` from nothing, then all fixtures and unit tests.

### P1: clone with CLONE_VM, without CLONE_THREAD and CLONE_VFORK
- **Cause** (read; Linux measured with flags 0x800700): `sys_clone` gives it to `fork()`, a new process with a copy. LSan's task takes a lock in shared memory that the parent holds, and the parent waits for `done` there: both hang. On Linux the task has its own pid and signal
  handlers, shares memory, descriptors and cwd, may PTRACE_ATTACH its parent, and only wait4 with `__WALL` sees its end.
- **Who:** ASan and LSan programs that end normally (leak check is the default), gperftools' heap checker; no fallback. Not affected (read): breakpad, Chromium's `credentials.cc`, glibc's posix_spawn. QEMU's linux-user refuses it with EINVAL, gVisor shares one memory manager.
- **Solution:** a second `Process` in the same Windows process, run by a thread, only for CLONE_VM, CLONE_FS and CLONE_FILES together (250 to 300 lines: new `process/task.rs`; `lib.rs`, `clone.rs`, `fork.rs`, `run.rs`, `ptrace.rs`, `sigbox.rs`, `proctab.rs`).
  Shared: `mem`, and as `Arc` `fds`, `cwd`, `root`, `umask`, `futex`, `vfs`. Its own: pid, signals, children, credentials. execve in it is refused. Not chosen: private memory as sections shown in two processes, over 1000 lines in the riskiest code.
- **To change on the way:** `ptrace::news` drops tracees of another tracer; `tell()` posts to a mailbox that the task has not; `watch_tracer` waits for our own process; `ppid` and `my_ids` read the process's own row; `child_ended` calls `futex_shared::died` with our own winpid;
  the task's end must not go through `exit_now`, its child handle becomes an event, CHILD_CLEARTID is written.
- **Risk:** high (fork, wait and exit of everybody): alone in its batch, after P7 to P14. **Check:** fixture `vmtask` with Linux's list above and 4 threads that are attached to; then image `lsan`: `12726 byte(s) leaked in 3 allocation(s)`.

### P3: io_uring
- **Cause:** not built. EPERM under Docker's profile, as on Linux, else ENOSYS. 13 recorded images ask for it, 12 are refused on Linux too and go on. Without it do not run: `iggy`, TigerBeetle, both with `seccomp=unconfined` only.
- **iggy uses** (measured, 2396 requests): setup flags 0x300 and a second ring for REGISTER_PROBE; READ, WRITE, WRITEV, RECV, RECVMSG, SENDMSG, FSYNC, OPENAT, STATX, MKDIRAT, RENAMEAT, UNLINKAT, LINKAT, ACCEPT, POLL_ADD (multishot, on an eventfd), ASYNC_CANCEL; enter with GETEVENTS and
  EXT_ARG. TigerBeetle adds CLOSE, CONNECT, SEND, TIMEOUT (read). No SQPOLL, no registered buffers or files, no links.
- **Solution:** `fs/uring.rs` (built, 833 lines): rings in a section that the descriptor maps; enter runs each entry through the existing call; what is not ready waits in one helper thread per ring with a `WaitSet`; closing the ring cancels all. Features up to EXT_ARG, unknown setup flags EINVAL.
- **Risk:** low for the default profile. With `unconfined` the 12 images would find a ring: run mariadb and mongo that way once. **Check:** fixture `uring` (probe, NOP, file, waiting RECV, multishot poll, cancel, ETIME, full ring, close with requests under way), recorded on Linux; then `iggy`.

### P2: packet sockets
- **Cause** (read; Linux measured): `net/packet.rs` answers EINVAL to PACKET_VERSION V3, which ends suricata's worker; libpcap goes back to V2. PACKET_TIMESTAMP: suricata only warns.
- **Solution now** (packet.rs, about 110 lines): `drain()` fills the current block and closes it when it is not empty and the one before is the program's no longer; no timer. Block header 48, `tpacket3_hdr` 48, `sockaddr_ll` at +48, mac at 82 + reserve, next offset in steps of 8,
  `tpacket_req3` 28 bytes. PACKET_TIMESTAMP is taken. Not chosen: a thread for each capture that closes blocks on time.
- **Later:** FANOUT (without it suricata uses one thread; taken without sharing out the frames, each packet would count once per CPU); SOCK_DGRAM for `-i any`, about 50 lines with the filter's negative loads; frames of UDP and FIN, 60 lines each, FIN in every socket's close.
- **Risk:** low, V2 shares `deliver`. **Check:** a V3 part in fixture `packet`, recorded on Linux; a unit test of the block layout; `[sweep: suricata]` on Windows, as no frames arrive under Wine.

### P4: /proc and /sys
- **a** `/proc/sys/kernel/arch` (4 lines, `proc/procfs.rs`): `x86_64` or `aarch64`. **b** `cpu*/cache/index*`, `cluster_cpus`, `die_cpus` (70 lines, `procfs.rs`): from `GetLogicalProcessorInformation`, which `topology()` calls already; openvino plans its threads by
  `shared_cpu_list`, so wrong data would do harm. **c** `smaps_rollup` and the fields that Linux has and we lack (50 lines, `memory/mod.rs`, `vfs.rs`): procps reads PSS and USS there, Redis `AnonHugePages`. With c: `/proc/PID/net` of others.
- **Risk:** low; CRaC reads smaps. **Check:** `what_images_open` without the "-" of those lines in `tests/kernel-files.txt`; a fixture that compares the names of the fields.
- **Not worth it:** `/sys/block` (Linux shows the host's disks), `/sys/dev/block` (our `st_dev` has major 0, nobody asks), `weighted_interleave` (came with 6.9, we are 6.6), `cpu_capacity`, `/proc/bus/pci`. `net/snmp` and `net/netstat` exist, their counters are 0:
  Windows counts for the whole host.

### P9: F187
- **Cause** (measured by its effect, read): `process/exit.rs` starts `sigbox::listen` before `proctab::register`. The listener finds no row, `posts()` is 0, so posted and taken stay unequal and `proctab.rs` hides that the process sleeps. A SIGKILL in that window also loses its status (read).
- **Solution** (about 15 lines): split `listen` into `open` (section and event, where it is) and `serve` (the thread, after `register`). Not chosen: moving `listen` as a whole, since `docker exec` would then have a visible process without a mailbox, and kill() ESRCH.
- **Risk:** low; the event stays signalled, so nothing is lost. **Check:** a fixture: 30 children that get a signal at once must show S after 100 ms.

### P10: ptrace and seccomp
- **a, cause** (measured; read): the thread is parked in `stopped_for()` (`signal/mod.rs`); the attach wakes it, it returns true, `run.rs` does the call again and never comes to `trace_point`. **Solution** (2 lines, not tried): `stopped_for` returns `ptrace::mine().is_none()` after `do_stop`.
  Risk low. Check: child in pause(), SIGSTOP, attach, wait: status 0x137f.
- **b, later:** real debug registers per tracee (`SetThreadContext`, SIGTRAP with TRAP_HWBKPT), about 100 lines in `engine-cpu`, a batch with Windows runs. Storing them without effect would pass LTP and let gdb's watchpoints never fire: worse than EIO.
- **c, not built:** every seccomp() in the recordings passes TSYNC, which is what we do.

### P11: what is left of gVisor's groups
- **a, cause** (measured: parent reads 1 thread, Linux 4): the count in the process table is written only by `proctab::update`; `spawn_thread` and `thread_exit` (`run.rs`) do not refresh it. **Solution** (8 lines): `proctab::set_threads`, one atomic store, at both. Who: `ps -L`, `top -H`, monitoring agents;
  50 recorded images read `/proc/N/status`. Risk low.
- **b, cause** (read): `Slot::live` checks the pid and reads the row again, which may be free by then. **Solution:** keep the pid it checked, 1 line.
- **c** (measured on Linux): `exec.rs` allows 4 scripts, Linux 5; `thread-self/status` (`vfs.rs`) asks the leader; `clock_getcpuclockid` of another process gives ESRCH (`time/clock.rs`, 20 lines).
- **Not built, no program known:** user namespaces (uid_map, setns), si_overrun, moving the aio ring, mempolicy (EPERM under Docker's profile), execute-only programs, late events of inotify, ids per thread beyond c.

### P12: LTP
- epoll01, fcntl14, fork14, futex_cmp_requeue01: thousands of forks against a limit of 60 s; no wrong answer known (a guess, settled by one run with a longer limit). inotify09 needs 150 s. ioctl_ns06: user namespaces. kcmp03: after P1. name_to_handle_at03: the call is refused, as many file systems do.
  prctl10: a faulting rdtsc cannot be had from user mode. connect02: IPV6_ADDRFORM, one old CVE.

### P21: a capture ring above 256 MiB
- **Cause** (measured in the engine under Wine): `net/packet.rs` ended a ring at 256 MiB, a number of ours. We have no PACKET_FANOUT, so suricata takes one thread, whose ring has 2049 blocks of 128 KiB: one block too many. On Linux it has several threads with 513 blocks each.
- **Who:** captures only. **Solution:** the limit is 4 GiB; Linux has none but its memory. The ring takes memory only when it is mapped. **Check:** suricata says "Engine started" under Wine (before: "failed to allocate RX Ring"); its alerts only on Windows, as Wine has no frames.
- **Not built:** PACKET_FANOUT; suricata and others go on without it.

### P43: a signal that ends `recv` more than 0.8 s late
- **Seen** (full run 52007453549, once; the same engine passed in run 51980904449, and 21 of 21 under Wine, 20 of them six at a time): `recv 2 1 with a limit, 1 signals`, `(Err(EINTR), late)`. A timer rings every 100 ms, SO_RCVTIMEO is 1 s: the result was right, it came after 900 ms, and only one signal had been delivered.
- **Ruled out by reading:** a lost wake-up of the waiting thread. `kick` (`signal/mod.rs`) sets its event on every tick, also while the signal is pending, so a miss costs 100 ms.
- **Left:** (a) the timer's thread was late (`fire_loop` looks after 1 s at the latest: a lost `notify` would look exactly like this); (b) the thread was woken and stood in `finish_sockets`, which waits for the cancelled poll request; (c) the machine, or all of the container, stood still for 0.8 s: then the test says something about GitHub's machine, and Linux would fail it as well.
- **Who:** (a) and (b) are in the path of every timer and of every wait on a socket.
- **Measurement:** the fixture says how long the call took, and how long a process that only sleeps 10 ms at a time was away meanwhile. `probe` runs it for eight minutes beside a program of Windows' own that does the same. Both away: (c). Neither: (a) or (b), which are then told apart by a time stamp at the tick.
- **Result** (`probe`, run [52060656915](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/52060656915), the engine of the red run): 73 runs, all good, beside 1938 starts of other containers; Windows' own program was never away for 150 ms. So it is rare, and a machine that stands still is not usual either: (a), (b) and (c) are all still open. No fix without more: the next failure prints which it is.
- **Not done:** running the gate again until it is green. **Risk** of the change to the fixture: none for the engine; its checks are the same.

### P22: a machine that does not end
- **Known:** `images (1)` held tsan, scylla, mono, pihole, openmpi, makepkg, openvino, plex, kubo, dragonfly. Neither the 25 minutes of the step nor the 40 of the job ended it; GitHub gave it up after exactly 45 and the log was lost. The other half, the gate and all earlier runs ended in minutes.
  So the runner was there and waited, most likely for a process that Windows could not end or that held the step's output (a guess).
- **Not the cause as far as Wine can show:** nine of the ten run here (openmpi, tsan, scylla, mono, openvino, plex, kubo, dragonfly pass; makepkg goes on, but its 2066 forks take minutes), none takes more than 2 GB of commit. `pihole` was not run.
- **Next** (measure, do not guess): `scripts/ci/sweep-watch.sh` ends the sweep after 18 minutes whatever happens, names the images without a result, and says what the processes left wait for and which cannot be ended. Run 51980904449 had the same ten images: all pass, in 3 minutes. So it is rare, or it was GitHub's machine; one good run does not tell.

### P20: an orphan's end is told before its parent's
- **Cause** (measured by its effect; the order is read, not proven to be the cause): `child_ended` in `process/fork.rs` moves the orphans (`proctab::orphan`, `adopt`) before it sets `ch.code`, so init can reap them while the parent does not count as ended yet.
  The order is wanted: whoever reaps the parent must find its orphans moved.
- **Who:** only a tracer that is init and adopts what it traces (a debugger or `strace -f` as PID 1). No image known to fail.
- **Solution, open:** both must appear at once, that is under the lock of `p.children`. It changes wait and exit for every program, so it belongs in the batch of P1. **Check:** in the fixture `ptrace`, `ends <= 2` becomes `ends <= 1`.

### P19: system calls of an ELF without section headers
- **Cause** (measured with `analyse()`: 0 sites; `strace` shows a raw `exit(5)`): without section headers `functions.rs` knows no functions, `e_entry` is not used, and the sweep starts in the ELF header. A zero in front of the entry swallows its first byte, and zeroes beside the call make `Judge` take it for data.
- **Who:** hand-made programs whose code is next to the headers. Not UPX (measured in the engine: packed static, packed static-pie, and glibc's static program with its section headers cut off all run), as their calls stand among ordinary code. On Windows a raw call reaches the NT kernel.
- **Solution** (`functions.rs`, about 60 lines): only if there are no section headers, follow the code from `e_entry`: jumps and calls to near targets, each run up to a jump, a return, a call, or what `Judge` calls odd. These runs are the known functions.
  Not chosen: `e_entry` as evidence for all files, as it would change the plans of every program.
- **Risk:** low; files with section headers do not come there. **Check:** unit test; `conform` part `execs`; the four programs above; `corpus.sh` as before.
- Seen on the way: the `ptrace` fixture counts one report of init too many when the tracee ends first. Linux gives the same counts as we do (measured), so the fixture is at fault.
