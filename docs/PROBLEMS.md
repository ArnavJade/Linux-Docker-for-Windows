# Open problems of batch 3 (list of 2026-12-26)

Order of work (the user, 2026-12-26): **list all problems, one research card each, choose the solutions, then solve in parallel.** No code for a problem whose card is not complete.
A card has: cause and how it is known (measured, read in a source, guess), who else uses it, solution with files, risk, check. Cards stand below the list, at most 12 lines each.
State: `research` (no complete card), `card` (ready to build), `built`, `Windows` (needs a run there), `no` (not worth it, with the reason).

## A. Images that do not run (first)

| # | Problem | Seen in | State |
|---|---|---|---|
| P1 | `clone` with CLONE_VM but without CLONE_THREAD or CLONE_VFORK gives the child a copy of the memory | `lsan`; programs built with ASan or LSan at their end | research |
| P2 | Packet sockets without TPACKET_V3, PACKET_FANOUT, PACKET_TIMESTAMP, SOCK_DGRAM | `suricata`; `tcpdump -i any` | research |
| P3 | No io_uring | `iggy`, which has nothing to fall back on | research |
| P4 | Files that /proc and /sys lack: `sys/kernel/arch`, `cache/index*/shared_cpu_list`, `mempolicy/weighted_interleave`, `dev/block/*/queue`, `net/snmp`, `net/netstat`, smaps | `filebeat`, `openvino`, `iggy`, `tdengine` read them, 3 of the 4 go on without | research |
| P5 | `fwait` beside a system call: 652 of 9072 calls in Plex were not patched | `plex` | built (`c93d630`) |

## B. Wrong behaviour that a program can meet

| # | Problem | Seen in | State |
|---|---|---|---|
| P6 | SA_RESTART restarts a call that has SO_RCVTIMEO with a fresh limit; Linux gives EINTR | by reading | research |
| P7 | A descriptor in a unix datagram that nobody read stays open for a moment after the receiver's close | `unix_peers`, 1 of 2 runs | research |
| P8 | A wait whose timer is signalled too early spins until its deadline and sleeps through wake-ups | `epoll` under Wine, 5 of 6 runs | research |
| P9 | F187: a child that got a signal at its start shows as R while it sleeps | by reading | research |
| P10 | seccomp filters hold for all threads; no TRACE, no USER_NOTIF; ptrace tracers per process | gVisor 7 + 25, LTP ptrace08 to 10 | research |
| P11 | exec, uid_map, setns, timers, aio ring, mempolicy: what is left of gVisor's groups | gVisor, about 80 cases | research |
| P12 | LTP: connect02, epoll01, fcntl14, fork14, futex_cmp_requeue01, inotify09, ioctl_ns06, kcmp03, name_to_handle_at03, prctl10 | LTP, 11 tests | research |

## C. The engine under Wine: what stops its use as a test here

| # | Problem | State |
|---|---|---|
| P13 | Memory: mapping, shadow, sysvipc, unix, overflow, rlimits, gostack, sparse, conform, futex_ops, vdso | research |
| P14 | Signals and processes: arch, signals, sigstress, forksig, jobctl, ptrace, timers, children, sleeps | research |
| P15 | Network: inet and net (Wine has no SIO_TCP_INFO: measured for inet), netdiag, packet, mqueue; sockets (this kernel has no IPv6) | card |

## D. Needs a run on Windows

| # | What |
|---|---|
| P16 | Batch 2: its full run, due from 2026-12-26 20:51 UTC |
| P17 | Batch 3: everything built since `9bec4a8` (unix sockets, netlink, TCP_CORK, credentials in /proc, Plex, dockerd), 14 new images, arm64 truth of pty, signals, jobctl |
| P18 | Two questions to Windows: does draining a socket before its close save the answer; who may bind `[::]:P` twice |

## Cards

### P15: network fixtures under Wine
- **Cause:** `inet`: we learn from `SIO_TCP_INFO` who closed first (TIME_WAIT); Wine has it not (measured: `unimplemented ioctl _WSAIORW(IOC_VENDOR, 39)`). `sockets`: errno 97, this container's kernel has no IPv6
  (measured: no `/proc/net/if_inet6`). No `eth0`: Wine's `GetAdaptersAddresses` fails without `/proc/net/ipv6_route` (measured; one change in its `nsiproxy.sys/ip.c` gave the adapters).
  `net`: Wine's server turns a UDP bind to an adapter's address into one to every address (its `server/sock.c`, `bind_to_interface`: read, not measured to be line 670). `netdiag`: `SIO_UDP_CONNRESET` is a stub in Wine (read).
  `packet` (no frames) and `mqueue` (a count of 0 instead of 1, once a hang): **not known**.
- **On Windows:** all six pass in the gate of `f82f431`, so the engine is not at fault as far as is known.
- **Solution:** take the `nsiproxy` change into `scripts/dev/wine-fs.patch`; list the others in `tests/truth/wine.txt` with these reasons. No change of the engine.
- **Risk:** none for the product. **Check:** `ip a` in Alpine under Wine shows `eth0`. **Verdict:** build with P13 and P14, whose changes touch the same patch file.
