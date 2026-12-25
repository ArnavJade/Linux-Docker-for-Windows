# How winlinux is built

What works and where it is. Rules for new code: `HANDOFF.md` §4. Reasons behind a `D12` or `F34`: `docs/archive/HANDOFF-archive.md`.

## What works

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

Limits: `HANDOFF.md` §7, and `grep -rn "shortcut:" crates`.

## Where things are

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

