# winlinux image sweep (binary copy of target/release/winlinux.exe, 2026-12-20)
Logs: `.harness/logs/sweep-<name>.log` (+ `.pull.log`, `.strace`). Many tests ran in parallel (load may affect timings/flakiness).
`rseq (334)` ENOSYS appears in nearly every run (harmless, glibc falls back) - not listed per image.

| image | test | result | time | notes |
|---|---|---|---|---|
| busybox | `busybox --list \| wc -l` | PASS | <5s | 410 |
| gcc:14 | compile+run C hello, pthread prog | PASS | ~2 min (pull 156MB) | |
| rust:1-alpine | `cargo new && cargo run` | **FAIL** | 1s | musl cargo: "Error relocating ... symbol not found" then guest segv (F1) |
| php:8.3-cli | json_encode, pcntl_fork | PASS (pcntl not compiled into image -> `nopcntl`) | 10s | fork not exercised |
| ruby:3.3-alpine | `ruby -e 'puts 1'`, Thread, fork | **FAIL** | <1s | host `wl.exe` itself segfaults, no message (F2) |
| perl:5 | fork+waitpid, JSON::PP | PASS | ~10s | |
| dotnet/runtime:8.0 | `dotnet --info` | PASS (runtime only; no SDK in image) | 3s | pull from mcr OK |
| elixir:1.17-alpine | `elixir -e 'IO.puts 1+1'` | **FAIL** | 29s | `fork: shared vma 0x300000000000: errno 13`; erl_child_setup dies (F3) |
| python:3.12-slim | `pip install requests` + import | PASS | 41s | requests 2.34.2 |
| ubuntu:24.04 | apt-get update; install curl | **FAIL** (rc 100) | 162-288s | update ok-ish; dpkg/apt fork fails: `fork: snapshot failed: errno 4` / `spawn failed: Access is denied (os error 5)` (F4) |
| fedora:41 | `dnf -y install which` | PASS | 48s | |
| archlinux | `pacman -Sy which` | **FAIL** | 3s | `seccomp (317)` ENOSYS -> "error restricting syscalls via seccomp: 22" (F5) |
| opensuse/leap | `zypper -n in which` | FAIL (partial) | 145s | rc 4: mirror DNS (`mirror.sjtu.edu.cn`, `mirrors.nju.edu.cn` "Could not resolve host") - likely host DNS/mirror, not engine; some mirrors worked ("done"). Retry needed (F8) |
| amazonlinux:2023 | `dnf -y install which` | PASS | 68s | |
| httpd:alpine | start on 20080, wget | PASS | 9s | |
| memcached:alpine | set/get via nc | PASS | 6s | STORED/VALUE v/END |
| caddy:alpine | version + file-server :20081 | PASS | 10s | listens; wget 404 is expected (no index in /etc) |
| traefik:v3 | `traefik version` | PASS | 9s | 3.8.3 |
| haproxy:alpine | `-c` + serve, wget | PASS | 9s | returned `ok`; `chroot (161)` ENOSYS (non-fatal) (F6) |
| mongo:7 | mongod --fork + mongosh ping | **FAIL** | 16s | host wl.exe segfault after 2x `io_uring_setup` ENOSYS (F2); also `Cannot fork` (F4). Foreground mongod ran >60s under strace w/o crash |
| rabbitmq:3-alpine | rabbitmq-server -detached + ctl status | **FAIL** | 47s | same Erlang fork failure as elixir (F3) |
| influxdb:2-alpine | influxd + /health | **FAIL (intermittent)** | 13s | `unable to open boltdb: madvise: cannot allocate memory` in parallel run; did not reproduce under `--strace` (F7) |

Counts: PASS 13 (busybox gcc php perl dotnet pip fedora amzn httpd memcached caddy traefik haproxy), FAIL 8 (rust ruby elixir ubuntu arch mongo rabbit influx[intermittent]), partial/infra 1 (suse).
Not run (time): grafana, eclipse-temurin/golang (known good).

## Failures, ordered by images unblocked

### F3. fork() with a shared VMA at 0x300000000000 -> errno 13 (EACCES) - Erlang/BEAM (elixir, rabbitmq; also anything BEAM: ejabberd, couchdb)
Evidence: `winlinux: fork: shared vma 0x300000000000: errno 13`, then `Failed to write to erl_child_setup: 32` (EPIPE), erl_crash.dump. Happens at BEAM startup (erl_child_setup is spawned via fork/exec).
Root-cause guess: fork snapshot of a MAP_SHARED mapping (probably the 0x3000_0000_0000 shared/anon-shm arena used for MAP_SHARED) fails with EACCES when the Windows section view can't be re-mapped into the child (protection/duplication of the section handle). Area: fork.rs shared-VMA duplication.

### F4. fork failures in apt/dpkg - ubuntu:24.04 (probably debian/ubuntu family generally, also mongo `sh: Cannot fork`)
Evidence: `winlinux: fork: snapshot failed: errno 4; child exit 103` (EINTR!) repeated (log lines 27,51,73,95..), `/var/lib/dpkg/info/ca-certificates.config: 68: Cannot fork`, `dpkg: unrecoverable fatal error, aborting: fork failed: Resource temporarily unavailable`; one run: `fork: spawn failed: Access is denied. (os error 5)` (CreateProcess denied - maybe under parallel load / AV). Reproduced in 2 runs (first parallel, second alone) -> real, not just load. Fedora/Amazon dnf (python) fork fine.
Root cause guess: fork snapshot step interrupted (EINTR -> signal arrives during snapshot, e.g. SIGCHLD/SIGALRM from apt's http method) and not retried; area: fork.rs snapshot vs signal delivery (sigbox). Wall time 3-5 min for apt-get update even on success paths.

### F2. Host `wl.exe` itself dies with "Segmentation fault" (no guest-fault message) - ruby:3.3-alpine, mongo:7 (with stdout redirected / --fork)
Ruby: reproduces 100% (even `ruby -e 'puts 1'`, <1s). Strace tail before death: multiple `stat ... ENOENT`, `mmap/munmap 0x1000`, `[strace 1000000] epoll_pwait(4,...,-1) ...` (a helper thread blocked in epoll), main thread `open/read/lseek/close` of a config file then `prlimit64`, `open ENOENT`, `open`, `read ELF header`, `mmap ... 0x2c000`, `mprotect`. No exit line -> the host process crashed (not a guest fault), possibly a Rust panic/abort path or stack overflow in a native handler. Mongo: after `io_uring_setup (425)` ENOSYS x2, host segfaults (non-deterministic: strace run of foreground mongod survived 60s).
Root cause guess: host-side crash, probably a signal-handler / guest-fault handler path (vectored exception handler returning to unmapped code) or ruby's thread w/ epoll (tid 1000000). Run with `cdb`/windbg to get a faulting address.

### F1. Alpine rust `cargo` - dynamic loader "Error relocating ...cargo: <garbage>: symbol not found" then guest segv
Evidence (strace tail):
```
open(0x1ffffff2f6e0,0x88000,0,0) = 0x3     (a shared lib, 0x3c0-byte ELF header read)
mmap(0,0x2c000,PROT_READ,MAP_PRIVATE)      = 0x1fffff704000
mmap(0x1fffff708000,0x22000,R|X,MAP_PRIVATE|FIXED) ; mmap(0x1fffff72a000,0x4000,R,FIXED) ; mmap(0x1fffff72e000,0x2000,RW,FIXED)
close; mprotect(0x1fffff72e000,0x1000,R) ; mprotect(0x1fffffffb000,0x1000,R)
writev(2,"Error relocating /usr/local/rustup/toolchains/1.100.1-x86_64-unknown-linux-musl/bin/cargo: <7 garbage bytes>: symbol not found")
winlinux: guest fault 0xc0000005 (read) addr 0x100017f9d650 [unmapped] at rip 0x1ffffff8f650 [[image] +0x23650]
```
Root cause guess: musl dynamic linker (ld-musl in cargo's interp) reading symbol-name string from a wrong/unmapped location after mapping a library whose file-backed segment layout (p_offset not page aligned, or MAP_FIXED over a PROT_READ file mapping, with RELRO mprotect) is not honoured: the symbol name pointer comes back as garbage -> reads strtab through wrong offset. Area: file-backed mmap with MAP_FIXED over an existing reservation / offset handling; plain musl binaries (golang/busybox) work, so specific to this layout (large cargo, probably libs at high offsets or DT_RELR relative relocs: cargo built by new rustc may use `DT_RELR`, which musl >= 1.2.4 supports - check if relocation of RELR entries is hitting an unmapped page).

### F5. archlinux pacman: `seccomp (317)` unimplemented
Evidence: `unimplemented syscall seccomp (317)` -> `error: error restricting syscalls via seccomp: 22!`, `switching to sandbox user 'alpm' failed`. Download sandbox needs seccomp(SECCOMP_SET_MODE_FILTER) (also setuid to alpm).
Fix idea: accept seccomp/prctl(PR_SET_SECCOMP) filter mode as a no-op returning 0 (also helps chromium-, systemd-, docker-style apps). Workaround for test: `pacman --disable-sandbox` (not tried, instruction was not to fix).

### F7. influxdb:2-alpine: `unable to open boltdb: madvise: cannot allocate memory` (intermittent)
Occurred in the parallel (7 images at once) run; a later solo run under `--strace` reached further without error (strace line: `madvise(.., 0x2000000, 0xf (MADV_?)) = 0`). Guess: madvise (bolt uses MADV_RANDOM/ MADV_WILLNEED on its mmap'd file) returning ENOMEM when the range spans non-contiguous VMAs or under memory pressure. Needs solo re-test without strace and with a probe (`wget /health`).

### F6. haproxy: `chroot (161)` ENOSYS - non-fatal (haproxy continued and served). Implement chroot as no-op/EPERM-safe or real prefix for fidelity.

### F8. opensuse zypper: DNS failures for Chinese mirrors only; rc 4 with "Installation has completed with error" after fallbacks. Likely environmental; re-run later. 

### Other observations
- `rseq (334)`: ENOSYS everywhere (harmless; can be silenced).
- `io_uring_setup (425)`: ENOSYS (mongod falls back; correct behaviour).
- php image lacks pcntl; fork path not tested for PHP. ruby fork/thread untested due to F2.
- During the sweep the copied `.harness/sweep/wl.exe` disappeared between runs (deleted by something external, possibly AV or the lead's cleanup); I re-copied as `wl2.exe`.
- Commands: scripts are `.harness/sweep/{lib,b1,b2,b3}.sh` (`t NAME TIMEOUT IMAGE run-args...`).
