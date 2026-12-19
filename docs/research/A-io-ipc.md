# Research A — I/O readiness, pipes, sockets, IPC (ISSUES.md §A, A1..A16)

Scope: `crates/engine-syscalls/src/{events,pipe,unix,net,netlink}.rs`, the file encode/decode half of
`fork.rs`, the poll/select/epoll/read/write/fcntl parts of `sys.rs`, `OpenFile::read/write` in `vfs.rs`.
Method: code reading only (no builds, no runs — another agent owns the build). Every finding below was
read in the code; none was reproduced at runtime, so each carries "confirm with a fixture" in the test
column. Line numbers are as of this audit; `sys.rs`/`net.rs` are being edited concurrently, so match on the
quoted function names if a line has moved.

Legend — severity P0 (data corruption / common image breaks) … P3 (cosmetic/perf). "Size" = rough lines of Rust.

---------------------------------------------------------------------------------------------------

## 1. Audit findings (new IDs A-G*)

Ordered by severity, then by cost-to-fix. "Breaks" = real programs that hit it.

| ID | Sev | Where | Linux does | We do | Breaks | Fix (summary) | Size |
|----|-----|-------|-----------|-------|--------|---------------|------|
| A-G1 | **P1** | sys.rs:1082-1107 (`select`/`pselect6`) | each fd_set is rewritten with exactly the ready fds | `out` of a set is written only `if n > 0`, and `n` is accumulated across sets. If the **read set has nothing ready but the write set does**, the read set is never rewritten and the guest still sees every fd it passed as readable | any `select(&r,&w,..)` using both sets (busybox nc/telnet, old C servers, python `select.select` with both lists, redis-cli older, connect-then-read loops) → spurious readable → read() blocks or EAGAIN spin | write `out` unconditionally per set (zero when none) whenever the call returns n>0; on n==0 zero all (already done) | 5 |
| A-G2 | **P0** | sys.rs:1299-1313 (`sendfile`) | with `offset==NULL` the *input file position advances only by bytes actually sent*; EAGAIN leaves it untouched | reads up to 1 MiB (advancing `inp.pos`), then `out.write()`; a short write (nonblocking socket, buffer full) or `Err(EAGAIN)` **loses the unsent bytes** (input offset already advanced). With an explicit offset ptr the pointer is advanced by `w` (OK) | **Go** `http.ServeContent`/`io.Copy(TCPConn, *os.File)` calls `sendfile(dst, src, NULL, n)` → silently truncated/corrupt downloads (caddy, traefik dashboards, minio, any Go static file server); Apache `EnableSendfile`; python `os.sendfile` w/o offset | read with an explicit offset (`pread` semantics from current pos), write, then advance `pos` by `w` only; return EAGAIN without moving pos. Also loop for blocking sockets until `count` or EOF | 25 |
| A-G3 | **P1** | vfs.rs:271 `FileKind::Pipe(h) => pipe::write(h.0, buf)`; pipe.rs:212 `write_any` | `O_NONBLOCK` pipe write: ≤PIPE_BUF atomic or EAGAIN; >PIPE_BUF partial write; EAGAIN only if 0 bytes fit | **O_NONBLOCK is ignored on pipe writes**: overlapped `WriteFile` blocks (uninterruptibly) when the 64 KiB buffer is full | node/libuv (all child-process stdio pipes are nonblocking), nginx channel, any producer faster than consumer → whole process wedges; deadlock instead of EAGAIN+epoll | gate every write on `WriteQuotaAvailable` (see §2 A4/A5) and return EAGAIN/partial; needs write end opened with `FILE_READ_ATTRIBUTES` | 70 |
| A-G4 | **P1** | events.rs:147 `_ => events & (EPOLLIN\|EPOLLOUT)` and :110 | write end of a pipe: POLLOUT only when ≥PIPE_BUF free; POLLERR when all readers gone; **never POLLIN** | the write end (and anything not special-cased) reports POLLIN and POLLOUT unconditionally; full pipe still "writable"; closed reader not reported | epoll on a write end registered EPOLLIN gets spurious wakeups (libuv/Python subprocess register pipe ends by role, but `select([w_end],[w_end])` style code and poll(POLLIN\|POLLOUT) on `O_RDWR` pipes do hit it); producers never learn the reader died until EPIPE | write-end readiness = quota check + `NamedPipeState==FILE_PIPE_CLOSING_STATE` ⇒ EPOLLERR; mask IN off write-only fds | 40 |
| A-G5 | **P1** | net.rs `Sock::new` (UDP) | ICMP port-unreachable is reported only to **connected** UDP sockets (ECONNREFUSED); unconnected sockets never see it | Windows reports it as `WSAECONNRESET (10054)` on the *next* `recvfrom` of any UDP socket (KB263823) → `map_err` → `ECONNRESET` | **musl `getaddrinfo`** (Alpine!): one unconnected UDP socket, queries every nameserver in resolv.conf; one dead NS → recvfrom fails → whole lookup fails. Also unbound/dnsmasq/coredns, DNS-based service discovery, QUIC/statsd/syslog clients | `WSAIoctl(s, SIO_UDP_CONNRESET, &FALSE)` (+`SIO_UDP_NETRESET`) on every SOCK_DGRAM socket in `Sock::new` and `from_duplicate` | 12 |
| A-G6 | **P1** | sys.rs `rw_vec` :385 | `readv/writev` = **one** operation: one UDP/unix-dgram datagram per writev; readv returns after the first available data | loops one `f.read/f.write` per iovec: a `writev` on a UDP/SOCK_DGRAM/SEQPACKET socket emits N datagrams; a blocking `readv` whose first iovec is filled completely **blocks on the second iovec** | writev to UDP (DNS/statsd/syslog clients, `sd_journal`), nginx `ngx_readv_chain` on blocking fds, pipes with 2+ iovecs (python `os.readv`, glibc stdio on pipes: `readv` is used by `fread` on some libcs) | for sockets/unix: gather → one `send`; for reads on stream fds: first iovec may block, later ones must use a nonblocking attempt (`OpenFile::read_nb`) | 30 |
| A-G7 | **P1** | sys.rs:895-921 (`ppoll`), :1052 (`pselect6`), :2127 (`epoll_pwait`) | the sigmask argument is installed atomically for the duration of the wait | `a[3]`/`a[4]` **ignored** | programs that keep SIGTERM/SIGCHLD/SIGHUP blocked and unblock only inside `ppoll/epoll_pwait/pselect` (tmux, haproxy master, dnsmasq, chrony, supervisord-like loops, many "self-pipe-less" servers): signal arriving while blocked in the wait never wakes it (hang); `wait_ready` sees `signal_pending()` computed with the *caller's* mask | `set_mask(tmp)` before `wait_ready`, restore after; if a signal is pending after return → return EINTR and use `set_suspend_restore` like `rt_sigsuspend` does | 25 |
| A-G8 | **P1** | pipe.rs:182 `read_any`, vfs.rs:165 | `read()` on a tty/console with `O_NONBLOCK`: EAGAIN if no input | `read_std(nonblock)` calls `PeekNamedPipe` on a **console** handle → fails → `available()==None` → `Ok(0)` = **EOF**. `readiness()` for tty stdin falls to `_ =>` = always readable | libuv `uv_tty`/node REPL (`docker run -it node`), python asyncio `connect_read_pipe(stdin)`, prompt_toolkit, ncurses programs doing `select(0, …, timeout)` for timers, redis-cli, `less`, `top` | console readiness = `PeekConsoleInputW` for a key-down (line mode: need a `\r`); nonblocking read = EAGAIN when none (see §2 A1) | 45 |
| A-G9 | **P2** | events.rs:110-116 `pipe_in` for `Stdio::In` | regular-file stdin is always POLLIN, never POLLHUP | `PeekNamedPipe` on a *file* handle fails → reported as `EPOLLIN\|EPOLLHUP` | `prog < input.txt` with poll-based readers treats HUP as "peer gone" and may stop reading with data remaining | `GetFileType(h)==FILE_TYPE_DISK` ⇒ always ready, no HUP | 8 |
| A-G10 | **P2** | events.rs:61-63 + :41 | ONESHOT: after delivery the interest is disarmed completely (even HUP/ERR masked) | sets `events=0` but `readiness(f, 0\|EPOLLHUP)` still returns EPOLLHUP/EPOLLERR for sockets (`poll_now` ORs 8/0x10 unconditionally) → disarmed entry fires again | libevent `EV_PERSIST`-less users, Netty/Boost.Asio ONESHOT mode, postgres-like WaitEventSet patterns | skip entries whose user mask (without ET/ONESHOT bits) is 0 | 3 |
| A-G11 | **P2** | events.rs:36 `collect` iterates `BTreeMap` from the lowest fd | ready list rotates (LT entries re-queued at the tail) | always starts at the lowest fd; with `maxevents` < ready count high fds starve | busy servers with maxevents=64/128 (Go uses 128, redis uses setsize) and >128 simultaneously-ready connections: fds above the cut-off never served | keep a rotating start cursor per Epoll | 10 |
| A-G12 | **P2** | sys.rs:2089 `epoll_ctl(ADD)` | EPERM for regular files, directories; EBADF/EINVAL checks; adds implicit EPOLLERR\|EPOLLHUP; EEXIST keyed by (file,fd) | succeeds for everything; regular files then report "always ready" | libuv probes with `epoll_ctl` to decide thread-pool vs poll for files (it handles EPERM — we return OK and the file is "pollable" forever-ready = busy loop); python asyncio `add_reader(file)` must raise PermissionError (test suites) | EPERM for `Host/Empty/Mem/Dir/Dev::Null|Zero|Full|Random` kinds | 6 |
| A-G13 | **P2** | events.rs:9-13 | events EPOLLPRI(2) EPOLLERR(8) EPOLLRDNORM(0x40) EPOLLWRNORM(0x100) EPOLLRDHUP(0x2000) | only IN/OUT/HUP (+ERR for Winsock). Pipes/unix never signal ERR; **EPOLLRDHUP never reported** | Go netpoller registers EPOLLRDHUP (works only because HUP is mapped to 'r'); nginx `ev->pending_eof` keep-alive close detection; haproxy `RDHUP` half-close handling; POLLRDNORM-only poll() callers | add bits; RDHUP = peer FIN seen (AFD_POLL_DISCONNECT) / unix EOF frame | 25 |
| A-G14 | **P2** | net.rs:302 `Sock::recv` / :863 shutdown | `shutdown(SHUT_RD)` ⇒ later `recv` returns **0** | Windows `recv` after `SD_RECEIVE` → `WSAESHUTDOWN (10058)` → mapped `EPIPE` (and SIGPIPE path is only for writes, but the read errors out instead of EOF) | Python `sock.shutdown(SHUT_RD)`, proxies half-closing (haproxy/nginx stream), Go `CloseRead` | map `WSAESHUTDOWN` on recv to `Ok(0)` | 3 |
| A-G15 | **P2** | net.rs:863 `shutdown` | shutdown on a **listening** TCP socket succeeds and wakes `accept()` with EINVAL | Winsock returns `WSAENOTCONN` → ENOTCONN to the guest; blocked `accept` loop (50 ms WSAPoll slices) never learns | Python/Java idiom "shutdown listener to stop accept thread"; gunicorn/uwsgi graceful stop | for listeners: set an `AtomicBool shut` the `block()` loop checks → EINVAL; return 0 | 12 |
| A-G16 | **P2** | net.rs:302-336 `recv` with `MSG_WAITALL` | blocks until the full buffer, bounded by the stream, not by the window | passes Winsock `MSG_WAITALL` (8) to a nonblocking socket: on Windows it returns `WSAEWOULDBLOCK` until the *whole* buffer is available; if `len` > receive window (64 KiB default; Winsock auto-tuning aside) it **never completes** | `recv(fd, buf, 1<<20, MSG_WAITALL)` (mysql/mariadb client libs, Redis cluster bus, python `recv_into(MSG_WAITALL)`, curl) → hang | emulate in user space: strip the flag, loop recv until full/EOF/EINTR | 15 |
| A-G17 | **P2** | net.rs:338 `Sock::send` blocking | blocking `send` returns only when **all** bytes are queued (or signal/error) | Winsock nonblocking `sendto` returns the partial count; the blocking wrapper returns it as-is | programs that don't loop (many hand-written `write(fd,buf,n)==n` checks, libpq via `pqSendSome` loops OK, but `printf`-to-socket via stdio, busybox httpd) → truncated writes on big buffers | in `send`, when `!nb` and stream: loop remaining with `block()` until done | 12 |
| A-G18 | **P2** | net.rs:653-694 `recvmsg` (INET) | UDP datagram larger than buffer sets `MSG_TRUNC` in `msg_flags`; `IP_PKTINFO`/`IPV6_PKTINFO`/`IP_TTL`/`IP_TOS` cmsgs; `MSG_ERRQUEUE` | `msg_flags` always 0, `msg_controllen` always 0; WSAEMSGSIZE swallowed in `Sock::recv` (returns len) | DNS servers (dnsmasq needs IP_PKTINFO; unbound/coredns/bind use pktinfo + truncation → TC bit), mDNS, DHCP, QUIC servers, Go `ipv4.PacketConn` | `Sock::recv` returns a `truncated` flag; implement `WSARecvMsg` + cmsg translation table (IP_PKTINFO Linux 8 ↔ Windows 19, IPV6_PKTINFO 50 ↔ 19, IP_TTL 2↔4 …) | 150 |
| A-G19 | **P2** | unix.rs:635-649 `send` stream with `data.is_empty()` | zero-length send on SOCK_STREAM sends nothing, returns 0 | frames an empty DATA message; the receiver's `recv` returns 0 = **EOF** | `write(fd, buf, 0)` on unix stream (some RPC libs probe with empty writes; Go `syscall.Write` with empty slice is a no-op in Go itself) | skip empty stream sends unless fds attached | 3 |
| A-G20 | **P2** | unix.rs:299 `read_msg`, :312 `pipe::io(..)` | blocking `recv`/`read` on AF_UNIX is interrupted by a signal (EINTR) | uses `pipe::io` = `io_intr(.., intr=false)`: **uninterruptible** (A4) — SIGTERM handler never runs while a thread sits in `recv` on a unix socket (D35 only fixed pipes) | every unix-socket daemon main loop that blocks in `accept`-less `recv` (supervisord, php-fpm child, dbus clients, `docker` CLI inside container) can't be signalled | `io_intr(h, true, true, ..)` (one-word change) | 3 |
| A-G21 | **P2** | events.rs:76-86 `EventFd::read` | blocking read is interruptible | `Condvar::wait` with no timeout and no signal check | `eventfd` readers needing SIGTERM (libuv threads, qemu-like loops) | `wait_timeout(20 ms)` + `signal::interrupted()` → EINTR (or Waker, §2 A1) | 8 |
| A-G22 | **P2** | vfs.rs `OpenFile.flags` per-process copy | O_NONBLOCK/O_APPEND status flags live in the *description*, shared by parent and child after fork | each process has its own `AtomicU32` copy after fork/SCM_RIGHTS | parent flips O_NONBLOCK on a pipe/socket after fork (nginx master vs workers on channel sockets, postgres latch pipes) and the other side doesn't see it → the other side blocks | put status flags in the same shared section as `Pos` (D42) or into a tiny per-description shared word | 40 |
| A-G23 | **P2** | net.rs:432 `setopt` `_ => Ok(())` | `SO_REUSEADDR`/`SO_REUSEPORT`/`SO_BINDTODEVICE`/`SO_RCVLOWAT`/multicast … have effects, and `getsockopt` returns what was set | everything unknown is dropped and `getsockopt` returns 0; `SO_LINGER` get unsupported; `SO_RCVTIMEO` not applied to unix sockets (unix.rs `setopt` ignores 20/21) | nginx `reuseport`, node cluster/`SO_REUSEPORT`, mDNS/multicast (consul, avahi), anything verifying `getsockopt(SO_REUSEADDR)` | see A7 design | 120 |
| A-G24 | **P3** | sys.rs:75-88 SIGPIPE; net.rs `map_err` | `send` never returns ECONNABORTED | `WSAECONNABORTED (10053)` → `ECONNABORTED` on send/recv of an established stream | Linux-assuming error switches (nginx logs "(103: Software caused connection abort)" only for accept) | map 10053 ⇒ ECONNRESET for send/recv | 2 |
| A-G25 | **P3** | events.rs:101-148 `FileKind::Netlink` | netlink readable only when queued | OK; but `Epoll::collect` takes `ep.collect(1)` for nested epoll recursively under the lock (re-entrancy: epoll in epoll cycles ⇒ stack overflow / deadlock on the same `interest` mutex) | rare (nested epoll in libuv `uv_loop_fork`, mio tests) | cycle check at ADD (ELOOP) | 15 |
| A-G26 | **P3** | unix.rs:754 `shutdown` | `shutdown(SHUT_RD)` wakes a blocked reader with EOF; `how>2` ⇒ EINVAL; writer after peer's SHUT_RD ⇒ EPIPE | `how==0` ignored; no validation; blocked `recv` never wakes | python/Go close-from-another-thread idiom on unix sockets | local `shut_rd` flag + cancel (`CancelIoEx`) of the blocked read | 25 |
| A-G27 | **P3** | pipe.rs:229-237 `fifo_name`, pipe.rs:275-281 | – | FIFO writer open = 5 ms sleep loop (latency up to 5 ms, burns a core wake-up) | shell `>fifo` patterns | `WaitNamedPipeW(name, timeout)` instead of sleeping | 6 |
| A-G28 | **P3** | pipe.rs:96-109 `available` | `FIONREAD` on write end = bytes in pipe | `PeekNamedPipe` on a write-only handle fails (needs GENERIC_READ) ⇒ `None` ⇒ treated as "broken pipe" in `size()` (reports 0) and in `readiness` for write-end `O_RDWR` | `ioctl(FIONREAD)` on writer end (rare) | same quota query | – |
| A-G29 | **P3** | sys.rs:895 `poll` | `nfds > RLIMIT_NOFILE` ⇒ EINVAL | silently truncates to 4096 | none seen | EINVAL | 2 |
| A-G30 | **P2** | net.rs `poll_now` called per fd; `wait_set_poll` (:39) | – | one `WSAPoll` syscall **per socket per check**, re-run every ≤10 ms by `wait_ready` (nap capped at 10 ms) even for a fully idle epoll — O(n) syscalls per 10 ms: 10k idle connections ≈ 1 M WSAPoll calls/s | redis/node/nginx/envoy with thousands of idle sockets burn a core; this is the *actual* cost behind A1 | batch (single WSAPoll array / AFD_POLL IRP), block until ready, cap idle wakeups (§2 A1) | – |

Confirmed-correct behaviours worth keeping (so nobody "fixes" them): `listen()` on an unbound AF_UNIX stream socket
**is** EINVAL on Linux (`unix_listen`: "No listens on an unbound socket"), so the `shortcut:` comment at
unix.rs:508 is wrong — only `bind()` with `addrlen==2` (autobind) and send/connect on an unbound socket with
`SO_PASSCRED` autobind; reading SCM_RIGHTS fds with plain `read()` **drops (closes) them** on Linux too — the real
bug there is only the leaked duplicate in the sender (A11); `SIO_TCP_INITIAL_RTO{Rtt=0xffff,Max=0xfe}` is the documented
"no SYN retransmission" setting; WSAPoll reports failed connects as `POLLHUP|POLLERR|POLLWRNORM` from Windows 10 2004
onward (MS docs) — so the current blocking-connect path is fine on this machine (26200) but would hang on 1909/Server 2019.

---------------------------------------------------------------------------------------------------

## 2. Per-issue solution designs (A1 … A16)

### Shared building blocks (used by several designs)

**B-1 `ntdll` by `GetProcAddress`.** The tree cannot rely on `windows-sys` raw-dylib (HANDOFF §3). Resolve once
(`OnceLock`) with `GetModuleHandleW(L"ntdll.dll")` + `GetProcAddress`: `NtCreateFile`, `NtDeviceIoControlFile`,
`NtCancelIoFileEx`, `NtQueryInformationFile`, `RtlNtStatusToDosError`. wepoll/mio do the same (mio via bindings).
New module `crates/engine-syscalls/src/nt.rs` (~80 lines: fn-pointer typedefs, `IO_STATUS_BLOCK`, `UNICODE_STRING`,
`OBJECT_ATTRIBUTES`, `FILE_PIPE_LOCAL_INFORMATION`). Unsafe confined there, `// SAFETY:` per call.

**B-2 Pipe free-space query.** `NtQueryInformationFile(h, &iosb, &mut FILE_PIPE_LOCAL_INFORMATION, 40, FilePipeLocalInformation = 24)`.
Layout (u32 each): `NamedPipeType, NamedPipeConfiguration, MaximumInstances, CurrentInstances, InboundQuota,
ReadDataAvailable, OutboundQuota, WriteQuotaAvailable, NamedPipeState, NamedPipeEnd`.
From the **writer's** handle `WriteQuotaAvailable` = free bytes in the reader's inbound buffer;
`NamedPipeState == FILE_PIPE_CLOSING_STATE (4)` / `DISCONNECTED (1)` ⇒ reader gone. Requires `FILE_READ_ATTRIBUTES (0x80)`
on the handle: change `pipe.rs:77` (`GENERIC_WRITE`) → `GENERIC_WRITE | FILE_READ_ATTRIBUTES` and the FIFO writer in
`open_fifo`. `DuplicateHandle(..., DUPLICATE_SAME_ACCESS)` in fork keeps it. Server ends (`PIPE_ACCESS_*`) already have it.
Pitfall (Cygwin has been bitten): `WriteQuotaAvailable` can read 0 / be unreliable while the reader has a *pending* read
(the quota is then accounted differently). Cygwin patches: sourceware.org/pipermail/cygwin-patches/2004q3/004917.html
(original nonblocking-write design on exactly this API), cygwin-cvs 2021q3 "pipes: workaround unreliable system info"
(https://sourceware.org/pipermail/cygwin-cvs/2021q3/014959.html) and the 2024 "switch pipe mode to blocking by default"
series (https://sourceware.org/pipermail/cygwin-patches/2024q3/012781.html). Mitigation for us: treat
`quota==0` as "full" only after a second query ≥1 ms later, and **never** let a *blocking* write depend on the number
(blocking writes fall back to the interruptible slice loop in A4). Our readers use `PeekNamedPipe`/overlapped reads, not
`PIPE_NOWAIT`, so the Cygwin "nonblocking read side" caveat does not apply the same way — add a fixture (`pipe-full.rs`).

**B-3 `Waiter` — one wake object per blocking syscall (the A1 core).** A thread-local manual-reset Win32 event `wake`
(plus the existing per-process signal event, §A1). Every in-process producer (`EventFd::write`, `Pump::push`, `TimerFd` expiry
thread, signal `kick`, unix reader threads) calls `waker.wake()` = `SetEvent`. Every blocking loop becomes
`register → check readiness → WaitForMultipleObjects([wake, sig, afd, pipe_zero_reads..], timeout) → deregister`.
"check after register, before sleep" removes lost wake-ups.

### A1 — event-driven poll/select/epoll (P1, ~550 lines, the big one)

*Linux semantics* (fs/eventpoll.c, fs/select.c): `poll` callbacks enqueue the waiter on each file's wait queue; the
waiter sleeps in `schedule_hrtimeout`; `ep_poll_callback` appends the epitem to `rdllist` and wakes sleepers. Level-triggered
items are re-polled on every `epoll_wait` and re-queued after delivery; ET items are not. `epoll_wait` cost is O(ready).

*Who depends:* everything with an event loop: nginx, redis, node, python asyncio, go netpoll (Go 1.21 idles in `epoll_wait(-1)`),
postgres `WaitEventSet`. Today an idle process wakes ≥100×/s and calls WSAPoll once per registered socket per wake (A-G30).

*Windows prior art:*
* **AFD_POLL** — wepoll (https://github.com/piscisaureus/wepoll, src/afd.c), mio (docs.rs/crate/mio/1.2.1/source/src/sys/windows/afd.rs),
  Rust `polling` crate (src/iocp/afd.rs), libuv `uv__poll` (win/poll.c), Wine's `afd.sys` emulation. Open a *helper* handle with
  `NtCreateFile(L"\\Device\\Afd\\Winlinux", SYNCHRONIZE, FILE_SHARE_READ|WRITE, FILE_OPEN)` (no EA ⇒ not a socket),
  `IOCTL_AFD_POLL = 0x00012024` via `NtDeviceIoControlFile` with
  `AFD_POLL_INFO { LARGE_INTEGER Timeout; ULONG NumberOfHandles; ULONG Exclusive; AFD_POLL_HANDLE_INFO Handles[N]{ HANDLE Handle; ULONG Events; NTSTATUS Status } }`.
  Handle = **base** socket handle (`WSAIoctl(SIO_BASE_HANDLE)`; needed when LSPs/`WSA_FLAG_OVERLAPPED` wrappers exist).
  Events: `RECEIVE 0x1, RECEIVE_EXPEDITED 0x2, SEND 0x4, DISCONNECT 0x8, ABORT 0x10, LOCAL_CLOSE 0x20, ACCEPT 0x80, CONNECT_FAIL 0x100`.
  Map: EPOLLIN ← RECEIVE|ACCEPT|DISCONNECT; EPOLLOUT ← SEND (SEND also fires on a *completed connect*); EPOLLPRI ← EXPEDITED;
  EPOLLRDHUP ← DISCONNECT; EPOLLHUP ← ABORT; EPOLLERR ← CONNECT_FAIL|ABORT. One IRP may carry **many handles** (that is how
  `select()` is implemented in mswsock), completes when any is ready, is cancellable with `NtCancelIoFileEx(afd, &iosb)`.
  wepoll caveats worth copying: AFD reports are level-based but *one-shot per IRP*; re-issue after every wake; socket closing
  completes with `AFD_POLL_LOCAL_CLOSE`; ET must be emulated (mio does it by re-arming on EWOULDBLOCK — **same trick as our D34**).
* **Named pipes** — libuv (`win/pipe.c uv__pipe_queue_read`): a **zero-byte overlapped `ReadFile`** on an overlapped byte-mode pipe stays
  pending until data or EOF (`ERROR_BROKEN_PIPE`) arrives; completion carries no data; readiness count is then asked with `PeekNamedPipe`.
  It does **not** consume data and is cancellable with `CancelIoEx(h, &ov)`. mio uses the same for `NamedPipe`.
  Because IOCP association is per *file object* and our pipe handles are `DuplicateHandle`d into children, **do not use an IOCP for pipes**;
  use per-wait `OVERLAPPED.hEvent` events. (Message-mode AF_UNIX pipes: a zero-byte read returns `ERROR_MORE_DATA` as soon as a message is
  queued — to be verified by a fixture; else fall back to the 5 ms slice for AF_UNIX only.)
* Cygwin does the same job with a helper thread + `WaitForMultipleObjects` in `select.cc` (https://cygwin.com, winsup/cygwin/select.cc) — simpler but one thread per call.

*Recommended design (two steps, fits the current `wait_ready(p, timeout, check)` shape):*

Step 1 — **replace the sleep in `wait_ready`** (`sys.rs:770`) with `Waiter::wait(timeout)`; keep `check` (the level-triggered truth).
Per call:
1. `check()` — as today, but `Sock::poll_now` no longer calls `WSAPoll`; it asks the AFD result of this wait if present.
   (If nothing ready:)
2. Build wait set from the interests/fds:
   * all Winsock sockets ⇒ **one** `AFD_POLL` IRP (N handles, `Timeout = INT64_MAX`, `Exclusive=0`) issued with `NtDeviceIoControlFile(afd, hEventAfd, …)`
     (event-based `IO_STATUS_BLOCK`, **no IOCP needed**). Wake object #1 = `hEventAfd`.
   * each readable pipe/FIFO ⇒ zero-byte overlapped `ReadFile` with its own manual-reset event (pool of events per thread); cancel after the wait.
   * eventfd / timerfd / unix `Pump` / signal: their `Waker` list holds the thread's `wake` event; add `wake` once.
   * the process signal event (below) so a signal is an immediate EINTR.
   * unsupported kinds (console, unix connected stream if the zero-read fails) ⇒ cap this wait at 5 ms (today's behaviour, degrade gracefully).
3. `WaitForMultipleObjects(n ≤ 64, …, timeout_ms)` (round timeout **up**; infinite = `INFINITE`). >63 pipes ⇒ chunk: wait on a "any-of" event
   signalled by `RegisterWaitForSingleObject` callbacks (thread-pool) — only needed past 63 pipe fds, rare.
4. Cancel leftover IRPs (`NtCancelIoFileEx`, `CancelIoEx`), loop to `check()`.
Signal wake-up: add a per-process manual-reset **`sig_event`** set by `Process::kick`, by the sigbox listener thread (`sigbox.rs:132` already has the
named auto-reset event — raise a second local event there) and `raise_thread`; reset when the signal is delivered. Then the 20 ms / 2 ms / 10 ms slices in
`futex.rs`, `pipe.rs:159`, `sys.rs:1010-1023 (rt_sigtimedwait/sigsuspend)`, `timer.rs:345`, `vfs.rs:217` (signalfd) all become waits on `sig_event` too (this also
fixes B5/B16-class latencies; coordinate with the process/signal worker).
Cost: one `NtDeviceIoControlFile` + one wait + one cancel per `epoll_wait` regardless of N sockets (O(N) inside AFD like `poll(2)`); idle = 0 wake-ups.

Step 2 (only if >5 k fds becomes a goal) — wepoll persistent mode: per-`Epoll` IOCP + one AFD helper per ≤~1000 sockets, one outstanding `AFD_POLL` per
registered socket whose `IO_STATUS_BLOCK` doubles as the completion key; `epoll_wait` = `GetQueuedCompletionStatusEx`. Pipes/eventfd can post to that IOCP with
`PostQueuedCompletionStatus`. ~+300 lines, O(ready). Do not do this before Step 1 is measured.

*Files/functions:* new `nt.rs`, new `waiter.rs` (`Waiter`, `Waker`, `thread_wake()`), `events.rs::readiness` gets `fn wait_source(&OpenFile, events) -> Src`
(`Afd(base_socket, mask) | Event(HANDLE) | PipeRead(HANDLE) | Waker | Slice`), `net.rs::{poll_now, wait_set_*}` removed, `sys.rs::wait_ready`.
*Pitfalls:* (1) never rely on AFD status alone — re-run `readiness` (level truth) after every wake; (2) `closesocket` while an IRP is pending completes it
with `LOCAL_CLOSE` — the Waiter holds `Arc<OpenFile>` clones for the duration of the wait so a concurrent `close(fd)` in another guest thread cannot free the `Sock` under the IRP;
(3) accepted sockets from `accept()` need `SIO_BASE_HANDLE` too; (4) the D39 accept lock must wrap `accept`, not the AFD poll; (5) `WSADuplicateSocket`ed child sockets are
distinct descriptors — AFD works per handle, fine; (6) AFD poll reports `SEND` immediately for any connected socket ⇒ EPOLLOUT is level-ready until the buffer fills, same as Linux.
*Test:* fixture `epoll-idle.rs`: 2000 idle sockets, assert process CPU time < 20 ms over 3 s and `epoll_wait` latency on a write < 1 ms.

### A2 — epoll / eventfd / timerfd / signalfd shared across fork (P1→**P2** in practice, ~250 lines)

*Linux:* all of them are file descriptions; fork/SCM_RIGHTS share them; the epoll interest list, eventfd counter, timerfd expiry state are common
(`man 7 epoll`: "a new file descriptor referring to the same open file description"). signalfd is the exception *by design*: it always reads the **caller's** pending signals,
only the mask is shared — the current "copy" is nearly right.
*Who depends:* eventfd across fork: Chromium/qemu-style IPC, Node cluster internals (no, uses pipes), PostgreSQL no (latch = pipe/eventfd per process); epoll shared: Python `selectors` + `fork` mistakes, Apache event MPM listener (created before fork? no, after), Go (no). Real demand is low; D41 already covered the postgres fd-number trap.
*Recommendation:* do eventfd and timerfd (cheap, same pattern as `fpos.rs::Pos::share`), defer epoll.
* **eventfd**: state = 8-byte counter in an unnamed pagefile section + unnamed mutex (like `fpos.rs`), plus two manual-reset events `readable`/`writable`
  (`DuplicateHandle` into the child in `encode_file`, adopted in `decode_file`; add kinds 10→13 carrying `(section, mutex, ev_r, ev_w)`). `read`: lock, if count==0 and blocking ⇒ unlock and
  `WaitForMultipleObjects([ev_r, sig_event])`; after every mutation set/reset the events under the mutex. `readiness` reads the counter directly; epoll uses `ev_r/ev_w` as `Src::Event`.
  Cross-process wake is then free (kernel event). EFD_SEMAPHORE unchanged.
* **timerfd**: the deadline/interval/ticks tuple in the same kind of section; arm a **`CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_MANUAL_RESET|CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS)`** per timerfd (handle duplicated to the child; both can wait on it). `read` computes ticks from `QueryPerformanceCounter`/`timer::mono()` (already shared system-wide, D29).
* **epoll** (defer, P3): shared table in `Local\winlinux-ep-<cid>-<id>` with slots `{desc_id u64, fd i32, events u32, data u64, flags(oneshot-disarmed), et_last u32}`; give every `OpenFile` a globally unique `desc_id = (winpid<<32)|counter` carried through fork/SCM_RIGHTS (also fixes A3). A waiter resolves slots against its own fd table by scanning for `desc_id`; slots whose description no longer exists in *any* process are reclaimed lazily by `proctab` liveness. Entries keyed by `(desc_id, fd)` also fix the "closed fd number reused ⇒ EEXIST" corner (A-G12 sibling). ~250 lines; only worth it if a workload shows it.
*Pitfall:* sharing counters across processes means a crashed holder can leave the mutex abandoned — use the existing abandoned-safe helper from `fpos.rs`.

### A3 — epoll via SCM_RIGHTS arrives empty (P2, 0 lines extra once A2-epoll lands; else WONTFIX)
Linux allows passing an epoll fd; nobody does in practice (no image seen). Resolve with the shared table above; until then document as WONTFIX-by-design and return `EBADF` instead of silently delivering an empty epoll? Recommendation: keep current behaviour (empty epoll, no crash).

### A4 — interruptible blocking pipe writes and AF_UNIX reads (P1, ~80 lines)
*Linux:* a blocked `write()` to a full pipe sleeps interruptibly: a signal ⇒ returns the **partial count** if >0 else `EINTR` (SA_RESTART restarts only when 0 written);
`pipe_write` wakes readers/writers via wait queues.
*Design:*
1. **AF_UNIX reads**: `unix.rs::read_msg` → `pipe::io_intr(h, true, true, …)`. A message is delivered atomically so `CancelIoEx` has no partial-count problem. (A-G20, 3 lines.)
2. **Pipe/unix writes** — never block *inside* `WriteFile`. New `pipe::write_intr(h, buf, nonblock)`:
   ```
   loop {
       q = write_quota(h)            // B-2, falls back to u32::MAX if the query fails
       if q == 0 { if nonblock → EAGAIN if done==0 else return done;
                   if interrupted() → done>0 ? done : EINTR;
                   wait: Sleep(1..10 ms) (no event exists for "writable"); continue }
       n = min(rest, q, 1 MiB); WriteFile(overlapped) → completes immediately because n ≤ quota
   }
   ```
   `PIPE_BUF` rule for `nonblock`: if `len ≤ 4096` and `q < len` ⇒ EAGAIN (atomicity); else write `min(len,q)` (partial).
   For blocking mode with a failed/unreliable quota query keep today's blocking `WriteFile` but cancellable: use `io_intr` with `intr=true` and, after `CancelIoEx`, read `GetOverlappedResult(bWait=TRUE)` — on cancel the byte count of a *byte-mode* pipe write is what was copied into the buffer (documented unreliable by Cygwin; accept only in the fallback).
3. `poll`/`epoll` POLLOUT for pipe write ends: `q ≥ 4096` (Linux: ≥ PIPE_BUF free; use `q >= 4096`). No wait event exists ⇒ a pipe write end that is *currently full* and being waited on forces the Waiter into a 2 ms slice (only while full — rare; libuv relies on EAGAIN+POLLOUT only for stdout floods).
*Pitfalls:* the quota is per pipe, shared by all writer processes — two writers may both see 4 KiB free and one then blocks in `WriteFile`; acceptable (still `intr` via fallback path). `O_DIRECT` packet pipes (`pipe2(O_DIRECT)`, flag accepted at sys.rs:1265) need message mode — not implemented; return `EINVAL` for `O_DIRECT` until needed (nothing in common images uses it except systemd/go-test helpers).

### A5 — AF_UNIX nonblocking send to a full peer still blocks (P1, ~40 lines)
*Linux:* `SOCK_NONBLOCK`/`MSG_DONTWAIT` send ⇒ EAGAIN when `sk_wmem_alloc` > `sk_sndbuf` (212992 default); datagram to a full receiver ⇒ EAGAIN; poll POLLOUT only while `unix_writable()`.
*Design:* same quota gate as A4 but message-mode pipes accept whole messages: before `pipe::write(h, frame)` in `Unix::send` (unix.rs:615/636/642) require `quota ≥ frame.len()` when `nonblock` else EAGAIN; blocking sends wait in `write_intr`'s loop (EINTR-able). `Unix::poll` (unix.rs:795): `r = events & 4` ⇒ only if `quota ≥ 4096+HDR`; unconnected-listening sockets keep `!4`. Buffers are 256 KiB (`instance`: `1<<18`) which is > Linux's 208 KiB — keep.
*Pitfall:* `connect()` side handle (`open_client`) has `GENERIC_READ|GENERIC_WRITE` ⇒ already has `FILE_READ_ATTRIBUTES`.

### A6 — FIFOs (P2, ~300 lines; the image-layer part is 10 lines)
*Linux (fs/pipe.c, `fifo_open`):* one pipe buffer per FIFO inode, shared by all openers; readers/writers counted; reader sees EOF when `writers == 0` after at least one writer ever opened (`w_counter`); `O_RDWR` opens both ends; `O_WRONLY|O_NONBLOCK` with no reader ⇒ ENXIO; `O_RDONLY|O_NONBLOCK` succeeds immediately.
*Docker images depend:* init scripts and daemons using `mkfifo` (postgres `pg_notify` no; `/var/run/*.fifo` in busybox syslogd/crond; supervisord `fifo`; tar-extracted FIFOs in layers (e.g. `/dev/xconsole`)).
*Design:*
* **Layer FIFOs (ENXIO today):** when the inode is `S_IFIFO` with empty inline data, derive the pipe name deterministically `\\.\pipe\winlinux-f-<cid>-<ino>` at `open` time (no persistence needed). 10 lines in the open path next to `open_fifo`.
* **Many writers/readers:** keep **one named-pipe server instance per FIFO per container** owned by a process that is a reader; additional *readers* `DuplicateHandle` the server handle from the owner (`OpenProcess(PROCESS_DUP_HANDLE)`, same as `unix.rs::take_fds`), additional *writers* `CreateFileW` the name with `FILE_SHARE_WRITE` — a byte-mode named pipe instance accepts exactly one client at a time, therefore for writer #2 create **extra server instances in the reader that merge into the same stream**… which Windows cannot do. So instead give the FIFO a **shared state section** `Local\winlinux-fifo-<cid>-<ino>`: `{readers, writers, w_counter, owner_winpid, srv_handle_in_owner, cli_handle_in_owner}`; **all writers `DuplicateHandle` the single client handle from the owner**, the owner keeps one extra server+client handle pair alive only while `readers>0`, and the *reader* detects EOF when `writers==0` (counter in the section, decremented on writer close/exit via `proctab` liveness) instead of from `ERROR_BROKEN_PIPE`. Use a named event in the section to wake readers on counter changes. Complex; do it only when a workload needs concurrent writers.
* O_RDWR write: use the duplicated client handle (fixes "O_RDWR cannot write").
* Writer open wait: replace the 5 ms sleep loop (A-G27) with `WaitNamedPipeW(name, 100)` + signal check.

### A7 — socket options (P1, ~120 lines)
*Linux semantics & who depends:* `SO_REUSEADDR` (every server: allows bind during TIME_WAIT; on Linux does **not** allow two live listeners), `SO_REUSEPORT` (nginx `listen … reuseport`, node `cluster`-less balancing, envoy, Go libs, Seastar), `TCP_CORK/NOPUSH` (nginx `tcp_nopush`), `TCP_QUICKACK/DEFER_ACCEPT/FASTOPEN/USER_TIMEOUT`, `IP_PKTINFO`, multicast (consul, mDNS), `SO_BINDTODEVICE`, `SO_RCVLOWAT`, `SO_LINGER` get, `SO_ATTACH_*`.
*Design (table-driven, replace the `match` in `Sock::setopt/getopt`):* an `opts: Mutex<HashMap<(level,name), Vec<u8>>>` in `Sock` so `getsockopt` echoes what was set (programs verify `SO_REUSEADDR`, `SO_KEEPALIVE`, `TCP_NODELAY`, `SO_LINGER`). Then:
| Linux (level,opt) | Action |
|---|---|
| SOL_SOCKET `SO_REUSEADDR`(2) | **TCP: store only** (Windows `SO_REUSEADDR` would let a second live listener bind and hijack — Linux semantics differ; Windows already permits rebinding over TIME_WAIT without it). UDP: `setsockopt(SO_REUSEADDR)` (needed for multicast listeners). |
| `SO_REUSEPORT`(15) | store; implement on `bind` (below). Until then UDP ⇒ Windows `SO_REUSEADDR`. |
| `SO_RCVTIMEO/SNDTIMEO` | already done for INET; add to `unix.rs::setopt` (store ms; apply in `recv`/`send` loops). |
| `SO_LINGER` get | return `{onoff,linger}` 8 bytes from stored value. |
| `TCP_CORK`(3) / `TCP_NOPUSH` | store; optional: map CORK on ⇒ `TCP_NODELAY` off + coalesce? keep store-only. |
| `TCP_QUICKACK`(12), `TCP_DEFER_ACCEPT`(9), `TCP_FASTOPEN`(23), `TCP_USER_TIMEOUT`(18), `TCP_MAXSEG`(2) | store; `TCP_MAXSEG` ⇒ Win `TCP_MAXSEG`? (not available) store only. |
| `IPPROTO_IP` multicast: `IP_MULTICAST_IF`32→Win 9, `IP_MULTICAST_TTL`33→10, `IP_MULTICAST_LOOP`34→11, `IP_ADD_MEMBERSHIP`35→12, `IP_DROP_MEMBERSHIP`36→13; Linux `ip_mreqn` (12 B) ⇒ truncate to `ip_mreq` (8 B) | translate |
| `IPPROTO_IPV6`: `IPV6_MULTICAST_IF`17→9, `MULTICAST_HOPS`18→10, `MULTICAST_LOOP`19→11, `JOIN_GROUP`20→12, `LEAVE_GROUP`21→13, `IPV6_V6ONLY` 26→27 (done), `IPV6_RECVPKTINFO` 49→49? (Windows `IPV6_PKTINFO`=19; Linux RECVPKTINFO=49) | translate |
| `IP_PKTINFO`(8)→Win 19, `IP_RECVTOS`(13), `IP_RECVTTL`(12), `IP_TOS` done, `IP_TTL` done, `IP_FREEBIND`(15), `IP_TRANSPARENT`(19), `IP_MTU_DISCOVER`(10) | PKTINFO real (needs A-G18); others store-only |
| `SO_BINDTODEVICE`(25) | accept `""`, `lo`, `eth0`, ifname from `netlink::ifaces()`; others `ENODEV`; effect: bind to that interface's address on next `bind` |
| `SO_PASSCRED`(16) on INET | `ENOPROTOOPT`? Linux accepts on INET; store |
| unknown level/name | keep success **only** for setsockopt of known-harmless names; for *unknown* names return `ENOPROTOOPT` (Linux behaviour; programs probe optional features such as `TCP_FASTOPEN`/`SO_ZEROCOPY` and downgrade) — risky to flip globally; do it only for names we explicitly list as unsupported. |
*SO_REUSEPORT on bind (nginx reuseport, ~80 lines):* container-scoped registry section `Local\winlinux-reuseport-<cid>` `{family, proto, ip[16], port, owner_winpid, handle_in_owner, refs}`. `bind()` with the flag: (1) look up; (2) if absent ⇒ bind normally and publish; (3) if present ⇒ `OpenProcess(PROCESS_DUP_HANDLE, owner)` + `DuplicateHandle(owner, handle → self)` and *replace* this `Sock.s` with the duplicated socket (UDP: sharing one endpoint gives the same "one datagram to one process" balance Linux has, minus the hash steering); accept lock D39 already serializes accepts. Document: balancing is thundering-herd not hash-based.
*Pitfall:* Windows `SO_EXCLUSIVEADDRUSE` on every TCP listener closes the port-hijack hole for processes outside winlinux — set it on `listen()` for TCP unless `SO_REUSEPORT` is in the table.

### A8 — O_ASYNC / SIGIO / F_SETOWN (P2→P3, ~40 lines for record-only, ~150 for delivery)
*Linux:* `fcntl(F_SETOWN, pid|-pgid)`, `F_SETSIG`, `O_ASYNC` ⇒ kernel `kill_fasync` sends SIGIO (or SIGURG for OOB) on readiness *edges*.
*Used by:* nginx channel (hint only, already harmless), some old servers, `dnsmasq`? no, `pppd`. Almost no container image relies on real SIGIO.
*Design:* (1) record `owner:AtomicI32`, `sig:AtomicU32`, `O_ASYNC` in `OpenFile` so `F_GETOWN/F_GETSIG/F_GETFL` round-trip (sys.rs:608/713 → ~15 lines; also stop F_SETFL from dropping O_ASYNC). (2) delivery only if needed: when a file with O_ASYNC is registered in a per-process `AsyncSet`, a service thread uses the A1 Waiter on those files and calls `signal::raise(owner pid, SIGIO)` on each rising edge; fork inherits via the A-G22 shared flags. Priority P3.

### A9 — netlink (P2, ~250 lines for change notifications; counters/inheritance ~60)
*Linux:* `RTMGRP_LINK|IPV4_IFADDR|IPV4_ROUTE` multicast groups push `RTM_NEWLINK/NEWADDR/NEWROUTE/DELxxx` on changes; `RTM_NEW*/DEL*` from a process without `CAP_NET_ADMIN` is `EPERM` (Docker's default caps exclude NET_ADMIN ⇒ **the current EPERM answer is correct**).
*Depends:* node `os.networkInterfaces()` (RTM_GETADDR dumps: done), Go `net.Interfaces()`, `ip`, `ifconfig`, systemd-networkd, consul/etcd (watch interface changes), `dhclient`. Notifications matter only to long-lived network daemons (rare in app containers).
*Design:* (1) **counters**: `IFLA_STATS64` from `GetIfEntry2` (`MIB_IF_ROW2.InOctets/OutOctets/InUcastPkts…`) in `netlink.rs::link()` and `/proc/net/dev` — 40 lines; (2) **inheritance**: encode kind 99 as a real kind carrying `{port, groups}` so the child re-creates a `Netlink` (fork.rs:177, decode kind) — 20 lines; (3) **notifications**: on `bind(nl_groups≠0)` register `NotifyIpInterfaceChange(AF_UNSPEC, cb, ctx, FALSE, &h)`, `NotifyUnicastIpAddressChange`, `NotifyRouteChange2` (iphlpapi; present in the import lib) whose callbacks synthesize the same `link()/addr()/route` messages (type `RTM_NEW*`/`DEL*` from `MIB_NOTIFICATION_TYPE`) into the socket's queue and call `Waker::wake` (A1). Cancel with `CancelMibChangeNotify2` on drop. Process-local (netlink sockets are per-process anyway).

### A10 — AF_UNIX abstract-name type mismatch, autobind (P2, ~30 lines)
*Linux:* `connect()` to an abstract/path address bound with a different socket type ⇒ `EPROTOTYPE` (paths already done); `bind(fd, {AF_UNIX}, 2)` (addrlen = 2) autobinds to an abstract name `\0` + 5 hex digits; `connect/sendto` on an unbound socket with `SO_PASSCRED` also autobinds; `listen()` on an *unbound* stream socket = `EINVAL` (current behaviour **correct**, delete the misleading `shortcut:` comment).
*Used by:* glibc `getaddrinfo` via nscd (no), D-Bus clients (unbound dgram sockets that expect replies), `systemd-journald` replies, `syslog()` DGRAM clients, `rsyslog`.
*Design:* (a) `resolve()` for abstract names: if `open_client` fails with `ERROR_FILE_NOT_FOUND`, probe `-t1/-t2/-t5` siblings with `CreateFileW(FILE_READ_ATTRIBUTES)`/`WaitNamedPipeW(.., 0)` — any exists ⇒ `EPROTOTYPE`, else `ECONNREFUSED`. (b) `Unix::bind`: empty path (addrlen 2) ⇒ `autobind(p)`: counter + pid ⇒ `\0%05x`, then the abstract path in `bind`. (c) in `send`/`connect` for DGRAM when `passcred && st.local.is_empty()` ⇒ autobind.

### A11 — SCM_RIGHTS: plain `read()` leak; sender exits before receive (P1, ~90 lines)
*Linux:* fds in flight hold a reference (`unix_gc`); they survive the sender's exit; `read()`/`recv` without a control buffer discards and closes them; `MSG_CTRUNC` closes the excess.
*Depends:* **runc/containerd console sockets, systemd socket activation helpers, nginx/haproxy worker-handoff (reload), Go `syscall.UnixRights` servers**, Chromium zygote — "send fd then exit" is the common pattern, so the current "lost if sender exited" is P1.
*Design:* 
1. `Unix::send`: when connected and the peer's Windows pid is known (it is: hello frames carry `win_pid`; store `peer_winpid` next to `peer_cred`), `OpenProcess(PROCESS_DUP_HANDLE, peer)` and `DuplicateHandle(me, h, peer_proc, &out, 0, FALSE, DUPLICATE_SAME_ACCESS)` **immediately at send time**, putting `out` (a handle valid *in the receiver*) in the blob with a flag `direct=1` plus the old `src_value` for the fallback. Receiver: if `direct` and `GetCurrentProcessId()==target_winpid` use the handle as is (no pull, works after the sender exits); else (socket was inherited by another process, or DGRAM/unknown peer) fall back to today's pull from the sender if alive.
   Leaks: if the receiver never reads, handles stay in its table until exit (Linux too keeps the inflight fds until the socket is closed — acceptable).
2. Plain `read()`: in `Unix::next` for `(false, None)`: call the same `take_fds` using `crate::signal::bound()` (the thread-bound `Process`) and immediately `drop` the result ⇒ the duplicates are closed instead of leaking in the sender (3 lines).
3. `MSG_PEEK` with fds must not consume: currently `rx.pending` retains `fds` (good).
*Pitfall:* sockets (Winsock) travel as raw handles (tag 8) — `DuplicateHandle` of a socket handle into another process works on Win8.1+ for IFS providers; keep the `WSADuplicateSocket` path for the fork case only.

### A12 — F_SETPIPE_SZ / F_GETPIPE_SZ (P3, ~15 lines)
*Linux:* default 65536; `F_SETPIPE_SZ` rounds up to a power of two ≥ 4096 (page), max `/proc/sys/fs/pipe-max-size` (1 MiB; EPERM above it for unprivileged), returns the new size; `F_GETPIPE_SZ` returns the capacity.
*Design:* keep named-pipe buffers at 64 KiB (`pipe.rs:66`; Windows cannot resize an existing pipe). Record `pipe_sz: AtomicU32` (default 65536) in `OpenFile`; SET ⇒ clamp/round, store, return it; GET ⇒ stored value; for non-pipes `EBADF`. If a workload demands true big pipes, create pipes with the larger quota requested by... (not possible after creation) — then create **all** pipes with 1 MiB `nOutBufferSize/nInBufferSize` (quota is charged lazily from pool on use). Not recommended up front. Used by: `git`, systemd, Go test harness, `pv`.

### A13 — splice / tee / vmsplice / copy_file_range (P2, ~120 lines)
*Linux:* zero-copy page moves; `splice` needs one end a pipe; `tee` duplicates pipe→pipe without consuming; `copy_file_range` file→file in-kernel; all have well-defined fallbacks for callers on ENOSYS/EINVAL/EXDEV (coreutils ≥ 9 `cp`, Go ≥ 1.15 `io.Copy` file→file, Go splice for TCP proxies, haproxy `option splice-auto`, nginx doesn't use). So ENOSYS is **tolerated**, but each fallback costs a probe + a slow path; `sendfile` correctness (A-G2) matters far more.
*Design:* `splice(fd_in, off_in, fd_out, off_out, len, flags)`: user-space loop identical to the fixed `sendfile` (pread/`Pos` handling for files, `recv`/`read` for sockets, honouring `SPLICE_F_NONBLOCK(2)` and `O_NONBLOCK`, ≤ 1 MiB chunks, EINVAL if neither end is a pipe, ESPIPE for offset on pipe). `tee`: for pipe→pipe `PeekNamedPipe(h, buf, n, &read, &avail, NULL)` (copies **without consuming**) then write to the out pipe via the A4 gated writer. `vmsplice` = `writev` on a pipe (read direction ⇒ `readv`). `copy_file_range`: loop `seek_read`/`seek_write` between `FileKind::Host` files with explicit offsets (update the guest `off_in/off_out` pointers, else `Pos`), same-file overlap ⇒ EINVAL, `flags!=0` ⇒ EINVAL. Optional later: `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (ReFS only) / `FSCTL_SET_ZERO_DATA` for hole punching. Put all four in a new `splice.rs`; wire syscalls 275/276/278/326 (x86-64: splice 275, tee 276, vmsplice 278, copy_file_range 326).

### A14 — Linux native AIO (`io_setup/io_submit/io_getevents/io_destroy/io_cancel`), io_uring (P3, ~250 lines if implemented)
*Linux:* `io_setup(nr, &ctx)` returns a context (a user address of a kernel-mapped `aio_ring` page; libaio's `io_getevents` fast path reads the ring if `magic==0xa10a10a1`); `io_submit` queues iocbs (`IOCB_CMD_PREAD/PWRITE/PREADV/PWRITEV/FSYNC/FDSYNC/POLL/NOOP`) with optional `IOCB_FLAG_RESFD` (eventfd completion notification); true async only with `O_DIRECT`.
*What images do on ENOSYS:* **nginx** (`--with-file-aio` in the official image): `ngx_epoll_aio_init` logs `io_setup() failed (38: Function not implemented)` and continues without AIO (only logs, as observed in ISSUES A14); `aio on;` would then fail per request — default config does not use it. **MySQL/MariaDB InnoDB**: `innodb_use_native_aio=ON` default; if `io_setup` fails it logs a warning and falls back to simulated AIO threads (documented behaviour). **PostgreSQL 16** doesn't use AIO; **PG 18** `io_method=worker` is the default (io_uring/AIO optional; `io_uring` unavailable ⇒ the doc says use `worker`/`sync`). **ScyllaDB/Seastar/ClickHouse (`local_fs_method=io_uring|pread`)** require it (rare in dev containers). **Docker's default seccomp profile allows `io_setup/io_submit` but blocks `io_uring_*` since Docker 25** — so `io_uring` ENOSYS/EPERM is correct.
*Recommendation:* **leave ENOSYS** (all common images degrade gracefully; the honest answer beats a half emulation). If Seastar/ScyllaDB is ever targeted: guest-visible context page (`map_anon` one page, magic left 0 so libaio takes the syscall path), host thread pool of `min(nr,8)` workers executing `seek_read/seek_write` (+ `FlushFileBuffers` for FSYNC), completion ring in host memory, `io_getevents` waits on the A1 `Waiter`, `IOCB_FLAG_RESFD` ⇒ `EventFd::write(1)`; `io_cancel` ⇒ `EAGAIN`/`ENOSYS`; `io_destroy` waits for in-flight. Windows' own overlapped file I/O + IOCP is a perfect fit but needs files opened `FILE_FLAG_OVERLAPPED`, which `OpenFile::Host` isn't — threads are simpler.

### A15 — SysV semaphores / message queues, POSIX mqueue (P3, ~400 lines total)
*Linux:* `semget/semop/semtimedop/semctl` (arrays, `SEM_UNDO` adjustments applied at process exit, `GETVAL/SETVAL/GETALL/SETALL/IPC_STAT/IPC_RMID`), `msgget/msgsnd/msgrcv/msgctl` (typed messages, `IPC_NOWAIT`, `MSG_NOERROR`), `mq_open/mq_timedsend/mq_timedreceive/mq_notify/mq_unlink` (queue = a pseudo-file in `/dev/mqueue`, fds are pollable).
*Who needs them:* Apache prefork/worker `AcceptMutex sysvsem` (default is `fcntl`/`pthread` on modern builds), old PHP `sem_get`, Oracle XE, postfix? (no), PostgreSQL only if built without unnamed POSIX semaphores (Debian/Alpine builds use `sem_t` in shmem ⇒ not needed — postgres passes the gate with SysV **shm** only). Rare for stock images ⇒ P3.
*Design (copy `sysvshm.rs` + `locks.rs`, which already solved the hard parts):* named section `Local\winlinux-sysvsem-<cid>` (slot table: key, id, nsems, per-sem `{val:i32, pid, ncnt, zcnt}`, ctime/otime, perms) guarded by a named mutex; `semop` evaluates the whole op vector atomically under the mutex; if it must sleep, register a waiter row and wait on an auto-reset named event exactly as `locks.rs` does (any change of the set signals the waiters' events; deadlock-free because the check is redone under the mutex); `semtimedop` timeout = wait timeout; `SEM_UNDO` accumulates an `undo[]` in `Process` and `Exit` hook applies it (a hard-killed process leaves it undone — same weakness as `locks.rs`; mitigate with `proctab` liveness at next `semop`). Message queues: section ring (header + 64 KiB..1 MiB payload) + two named events (`not_empty`, `not_full`), type-filtered `msgrcv` by scanning. POSIX mqueue = same ring exposed as a `FileKind` (so it is pollable via A1 `Src::Event`) plus `/dev/mqueue` virtual directory. Use `ERROR_ALREADY_EXISTS` semantics from `sysvshm.rs` for `IPC_EXCL`.
*Pitfall:* key→id mapping must be generation-numbered like sysvshm slot 0 so stale ids give `EIDRM`.

### A16 — network namespace / port publishing / inter-container DNS without a VM (P1, ~500 lines + CLI)
*What is feasible on Windows without Hyper-V/VM?* Real isolation (veth/bridge/netns) needs HNS/vSwitch (Windows Containers / WinNAT) which requires Hyper-V networking (https://techcommunity.microsoft.com/blog/virtualization/windows-nat-winnat----capabilities-and-limitations/382303; HNS creates the NAT rules/mappings; no dynamic mappings; not usable for plain Win32 processes) ⇒ **rejected**. What *is* feasible is **user-space network virtualization at the syscall layer**, which we already own because every sockaddr passes through `net.rs` (`read_addr/to_win`, `from_win/put_addr`, `name()`):
1. **Per-container loopback identity.** Windows treats all of `127.0.0.0/8` as loopback (bind/connect to 127.x.y.z needs no adapter; verify with a fixture on this build). Allocate one address per container: `127.<net>.<hi>.<lo>` (e.g. first container of user network `n` = `127.18.0.2`; Docker's gateway analogue = `127.18.0.1`). Persist the table in `Local\winlinux-net-<network>` (a shared section like proctab).
2. **Bind rewriting** (`net.rs` op 49): guest `bind(INADDR_ANY:p)` or `bind(127.0.0.1:p)` ⇒ Winsock bind to the container IP `:p`; `getsockname()` returns what the guest bound (store the guest-visible sockaddr in `Sock`), so separate containers can both listen on `:80`/`:5432` — exactly what a netns gives. Outbound (unbound/connect) sockets are untouched ⇒ Internet access works as today (host stack, host DNS). `connect(127.0.0.1:p)` inside a container ⇒ container IP:p; `connect(<peer container IP or name>)` works because peers are plain 127.x addresses. UDP/multicast: same rewrite for bound sockets.
3. **Inter-container DNS**: Docker's embedded DNS at `127.0.0.11`. Run a tiny resolver thread in the CLI/daemon process listening on `127.0.0.11:53` (UDP+TCP; Windows can bind 127.0.0.11) answering container names/aliases from the network table and forwarding everything else to `net::host_dns()`; write `nameserver 127.0.0.11` + `options ndots:0` into each container's `/etc/resolv.conf` (D22 already writes the file). Static alternative: write peers into `/etc/hosts` at start (no dynamic updates) — good first cut.
4. **`-p hostPort:containerPort[/proto]`**: a **user-space forwarder** like Docker's own `docker-proxy` (it *is* user-space even on Linux when hairpin/loopback is used): the CLI/daemon opens `0.0.0.0:hostPort` (TCP accept loop, UDP session table with 60 s idle expiry) and relays to `containerIP:containerPort` with two `copy` threads (or the A1 AFD loop for scale). Because the target is loopback, no firewall prompt for the guest side; the host-side listener triggers the Windows Firewall prompt once (document; or add a `netsh advfirewall` rule when elevated). `-p 127.0.0.1:8080:80` binds the loopback only. `-P`/random ports allowed.
5. `--network host` (today) stays as the default for the Stage-3 gates; `--network bridge|<name>` selects the above; `--network none` ⇒ no non-loopback bind/connect (`ENETUNREACH` filter in `connect`).
6. Gaps to document: guest sees `eth0` with the container IP (netlink synth, `netlink.rs::ifaces`: report the 127.x address instead of the host adapter for bridge mode); `ping` between containers (raw ICMP) unsupported; ephemeral-port exhaustion and `SO_REUSEPORT` semantics unchanged; Windows excluded port ranges (`netsh int ipv4 show excludedportrange`, Hyper-V/WinNAT reserve ~50 ranges) make some binds fail with `WSAEACCES` ⇒ EACCES — detect and report a useful hint.
*Prior art:* WSL1 did **host networking with the Windows stack** (lxcore maps sockets to AFD/Winsock; no netns) — pico-process overview https://learn.microsoft.com/archive/blogs/wsl/pico-process-overview and WSL system calls https://learn.microsoft.com/archive/blogs/wsl/wsl-system-calls; Cygwin sockets over Winsock; Wine `afd.sys`; none virtualize addresses — the loopback-aliasing + forwarder design above is ours, similar in spirit to Docker's `userland-proxy`.
*Files:* `net.rs` (address translation hooks in `read_addr`, `put_addr`, `name`, `Sock::new` stores `guest_addr`), new `netns.rs` (table + allocator + DNS answerer), CLI (`cli-runner`) for the forwarders/resolver and `/etc/hosts`. Coordinate with the Docker-surface worker (F4/S5-03).

---------------------------------------------------------------------------------------------------

## 3. Recommended implementation order (smallest change → largest breakage removed)

**Wave 0 — one-line / few-line correctness fixes (≈ 2–3 hours, no new infrastructure):**
1. A-G1 select write-set bug (5 lines) — P1.
2. A-G2 sendfile data loss (25 lines) — **P0** (Go file servers).
3. A-G5 `SIO_UDP_CONNRESET` on UDP sockets (12 lines) — fixes musl DNS with a dead nameserver.
4. A-G20 `read_msg` → `io_intr(.., true, true)` (3 lines) = A4 for AF_UNIX reads; A-G21 eventfd `wait_timeout`+EINTR (8 lines).
5. A-G10 ONESHOT disarm, A-G12 EPERM for regular files, A-G14 `WSAESHUTDOWN`→0, A-G19 empty stream send, A-G9 file-stdin HUP, A-G29 nfds EINVAL (≈ 25 lines total).
6. A-G7 sigmask for ppoll/pselect6/epoll_pwait (25 lines).
7. A-G6 `rw_vec` for datagram sockets/pipes (30 lines).

**Wave 1 — pipe/socket semantics (≈ 1 day):**
8. `nt.rs` + B-2 quota helper; `write_intr` ⇒ A-G3 (nonblocking pipe write), A4 (interruptible writes), A5 (AF_UNIX nonblocking send), A-G4 (write-end readiness, POLLERR, no spurious POLLIN). Add fixture `pipe-full.rs` (fill 64 KiB, EAGAIN, drain, POLLOUT, SIGALRM during blocked write).
9. A-G16 `MSG_WAITALL` loop, A-G17 blocking send loop, A-G15 shutdown(listener), A-G11 epoll fairness, A-G13 event bits (RDHUP/ERR/PRI), A-G8 console nonblocking read + readiness.
10. A11 (direct handle duplication at send time + closing on plain read), A10, A12.

**Wave 2 — the event-driven core (≈ 2–3 days, biggest quality jump):**
11. A1 Step 1: `waiter.rs` + `sig_event` + AFD single-IRP poll + zero-byte pipe reads + wakers on eventfd/timerfd/Pump; removes A-G30 CPU burn and the 1–10 ms latency, and (with `sig_event`) the 20 ms/2 ms signal slices in futex/pipes/sigtimedwait. Measure with `epoll-idle.rs` before considering Step 2.

**Wave 3 — breadth (as workloads demand):**
12. A7 option table + SO_REUSEPORT registry; A-G18 recvmsg control data/MSG_TRUNC (DNS servers); A13 splice family (`splice.rs`); A-G22 shared status flags; A2 eventfd/timerfd sharing; A6 layer FIFOs (10-line part) then full FIFO sections; A9 counters + inheritance, then notifications.
13. **A16** per-container loopback identity + `-p` forwarder + `127.0.0.11` resolver — start right after Wave 1 if Stage 5 (Docker CLI) is the next milestone, it is independent of A1.
14. A14/A15/A8/A3: leave as ENOSYS / record-only until a target image needs them (nginx/mysql/postgres all degrade gracefully).

### Verification fixtures to add (`tests/fixtures/*.rs`, run through `scripts/build-fixtures.ps1`)
`select-both.rs` (A-G1), `sendfile-eagain.rs` (A-G2, nonblocking socket + slow reader + sha256), `udp-connreset.rs` (A-G5), `pipe-full.rs` (A-G3/A4/A-G4), `unix-sig.rs` (A-G20: SIGALRM interrupts `recv`), `unix-fdpass-exit.rs` (A11: sender exits before recvmsg), `epoll-idle.rs` (A1: CPU time + latency), `ppoll-mask.rs` (A-G7), `readv-dgram.rs` (A-G6).

## Sources used
* wepoll README/source: https://github.com/piscisaureus/wepoll (src/afd.h, src/afd.c — `IOCTL_AFD_POLL 0x00012024`, `NtCreateFile \Device\Afd\Wepoll`, `NtCancelIoFileEx`)
* mio AFD backend: https://docs.rs/crate/mio/1.2.1/source/src/sys/windows/afd.rs , https://docs.rs/crate/mio/0.8.8/source/src/sys/windows/afd.rs (even/odd tokens, ET simulation via re-arm on WouldBlock)
* Rust `polling` crate AFD: https://docs.rs/crate/polling/3.7.2/source/src/iocp/afd.rs
* libuv named-pipe zero-byte reads: https://github.com/libuv/libuv/blob/v1.x/src/win/pipe.c (`uv__pipe_queue_read`, `uv_zero_`)
* WSAPoll failed-connect bug and its fix (POLLHUP|POLLERR|POLLWRNORM from Windows 10 2004): https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsapoll , https://daniel.haxx.se/blog/?p=4300 , https://daniel.haxx.se/blog/2012/10/10/
* Cygwin pipe non-blocking writes / quota reliability: https://sourceware.org/pipermail/cygwin-patches/2004q3/004917.html , https://sourceware.org/pipermail/cygwin-cvs/2021q3/014959.html , https://sourceware.org/pipermail/cygwin-patches/2024q3/012781.html
* UDP connection reset: Microsoft KB 263823 (mirror https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/263/823.HTM); Go issue https://golang.org/issue/5834 ; GLib gsocket MR https://gitlab.gnome.org/GNOME/glib/-/merge_requests/1844
* epoll fork/ET/oneshot semantics: https://man7.org/linux/man-pages/man7/epoll.7.html ; kernel `fs/eventpoll.c` (`ep_item_poll`, `ep_send_events`, EP_PRIVATE_BITS), `fs/pipe.c` (`pipe_write`, `fifo_open`), `net/unix/af_unix.c` (`unix_listen`, `unix_stream_connect`, `unix_dgram_sendmsg`, `scm_destroy`), `net/core/stream.c` (`sk_stream_error`)
* WSL1 architecture (host-stack sockets, lxcore): https://learn.microsoft.com/archive/blogs/wsl/pico-process-overview , https://learn.microsoft.com/archive/blogs/wsl/wsl-system-calls
* WinNAT/HNS limits: https://techcommunity.microsoft.com/blog/virtualization/windows-nat-winnat----capabilities-and-limitations/382303 , https://learn.microsoft.com/en-us/virtualization/windowscontainers/container-networking/architecture
* PostgreSQL AIO fallback (`io_method=worker|sync`): https://www.postgresql.org/message-id/19369-aa853da20e970a89@postgresql.org ; nginx `ngx_epoll_aio_init` / InnoDB `innodb_use_native_aio` fallback from source knowledge (not re-fetched — no page returned by search; confirm against `ngx_epoll_module.c` / `os0file.cc` if relied upon).

## Not verified (honest limits)
No code was run. Specific claims that need a fixture before the fix is trusted: zero-byte overlapped `ReadFile` completion on **message-mode** pipes; `WriteQuotaAvailable` accuracy with a pending reader; `127.0.0.0/8` aliasing and bind to `127.0.0.11` on this Windows build; `DuplicateHandle` of Winsock handles across processes on this build; AFD single-IRP multi-handle behaviour with >1000 handles; exact nginx/InnoDB ENOSYS fallback text (taken from ISSUES.md + memory).
