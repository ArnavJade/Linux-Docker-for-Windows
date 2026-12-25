## Plan card: PIPELINE §5 step 4 (split `engine-syscalls`)

All lines are at `2a3129f`; paths are under `/home/user/Linux-Docker-for-Windows/crates/engine-syscalls/src` unless noted. Steps 0 and 1 should land first. I edited, committed and pushed nothing in the repo. Experiments ran in a scratch copy (rustc 1.100.1); it and my worktree are removed.

**Recommendation**
- **Files:** move them into folders with `#[path]` in lib.rs, so module names stay flat (`crate::vfs`, `engine_syscalls::net`). Use `net/mod.rs`, `memory/mod.rs` and `signal/mod.rs` for those three, which need no attribute; `signal/a64.rs` then still resolves.
- **Dispatcher:** keep **one `match` in sys.rs** and turn each long arm into a named function in an area file.

### 1. Inventory
`*` = private `mod`. 46 are `pub mod`, 16 private (lib.rs:3-64).

| Folder | n / lines | Modules (lines) |
|---|---|---|
| fs | 16 / 8154 | vfs 1825, pty 1247, inotify 773, files* 706, locks 693, aio 480, events 427, tty 371, perm 297, splice 279, memfd* 231, fpos 212, eventfd* 209, moves* 148, xattr* 129, relay 127 |
| net | 11 / 8745 | unix 2416, net 1820, netlink 1056, tcp* 669, sockopt* 646, bridge 639, udp* 533, errqueue* 405, icmp 235, ports 218, dest* 108 |
| process | 12 / 5943 | fork 1831, ptrace 1136, proctab 879, seccomp 426, seccomp_profile 390, rlimit 283, rusage 252, sched* 252, window* 252, cred* 173, pidfd 40, procctl 29 |
| memory | 2 / 974 | memory 913, shm 61 |
| ipc | 7 / 4287 | sysvipc 972, mqueue 740, ring 739, futex 666, sysvshm 406, futex_shared 392, pipe 372 |
| signal | 3 / 1765 (+a64 125) | signal 1064, sigbox 391, sigsend 310 |
| time | 1 / 452 | timer 452 |
| proc | 5 / 2572 | procfs 1067, procself 518, procnet* 479, procask* 387, cgroup 121 |
| stays in src/ | 5 / 5432 | sys 4022, waiter 750, strace* 255, arm64 218, guest 187 |

**Outside references** (unchanged with `#[path]`):
- cli-runner: main, publish, runcfg, supervise. docker-api: api, exec, extra, netvol, state. containerd-shim: task. `tests/run_fixtures.rs` uses only `Process`.
- Modules used: bridge, cgroup, fork, icmp, net, netlink, ports, procfs, proctab, pty, relay, seccomp, seccomp_profile, shm, sigbox, tty, vfs. Root items: `Process`, `ThreadCtx`, `Caps`, `DOCKER_CAPS`, `CAP_NAMES`.

**File-dependent code**
- **`procfs.rs:1005`** `include_str!("../../../tests/kernel-files.txt")` needs one more `../` after the move. It is test-only, so a release build will not catch it.
- `engine-vfs/src/peer.rs:118-150` walks all sources and exempts by file name (`peer.rs`, `supervise.rs`, `faults.rs`). Do not give a new file one of those names.
- I found no script or workflow naming a `src/X.rs` of this crate (`scripts/sweep-report.sh:19` mentions lib.rs in a comment).
- To update: module names in HANDOFF.md §5, and the "sys.rs" comments at `splice.rs:2` and `xattr.rs:2`.

### 2. sys.rs
- `dispatch(p: &Arc<Process>, ctx: &mut ThreadCtx, nr, a: [u64;6]) -> Flow` (27-79): strace, `call`, `edges`, SIGPIPE. Callers: lib.rs:1380, arm64.rs:183.
- `call` (1392-3461): one local, `m = &p.mem`. The match (1394-3460) is the tail expression, so `?` and `return` in an arm mean the same inside a function. No labels, macros or unsafe in it.
- `ctx` is used only by sigreturn (1557), clone/fork/clone3 (1933-1960), sigaltstack (2755) and arch_prctl (2980-2999).
- 196 arms: 85 are one line; 106 are over 3 lines and hold 1,969 lines. 330 numbers are named.
- **Order matters** for guarded arms: 1471-1472, 1539-1540, 1837, 2448-2451, 3164, 3382.

Arm groups (interleaved; classified by first number, so approximate):

| Area | Arms / lines | Main places |
|---|---|---|
| fs | 72 / ~1000 | 1395-1467, 1605-1737, 1870-1910, 2154-2537, 3099-3450 |
| process (incl. uname, sysinfo) | 50 / 640 | 1911-2153, 2632-3023, 3296-3389 |
| time | 19 / 205 | 1763-1869, 2539-2569, 3045-3098 |
| signal | 15 / 120 | 1512-1604, 2115-2130 |
| ipc | 16 / 55 | 1474-1509, 3164-3185 |
| memory | 18 / 22 | 1468-1473, 1742-1755 |
| net | 2 / 11 | 1914, 1924 |

Helpers to move:
- `impl Process` 104-1130 (fs, split into several files).
- Poll helpers 1174-1251 (fs). Time helpers 1269-1342. prlimit 1343-1391.
- clone 3464-3563 (process). Futex 3564-3852 (ipc).
- truncate/resize/xattr_node 3853-3936 (fs); keep `pub(crate) use` in sys.rs for `crate::sys::*` callers.
- Masks and seccomp 3937-4022.

**Why one match:**
- A duplicate number is still reported as unreachable.
- Numbers are listed once.
- The order of guards is kept.
- Per-area `dispatch -> Option` tried in turn would lose duplicate detection across areas and need a fall-through chain.

**Measured (release exe):**
- A script turned all long arms into functions (105); it built first time, with one warning (unused `m`).
- `call`'s stack frame fell from 4,728 to 456 bytes; the largest new function uses 1,512. Guest threads have 1 MiB (lib.rs:1229).
- I found no `returns_twice` or unwinding trick. Signals are delivered after `dispatch` returns.
- getpid stays inline, and read/write and futex already call out. I did not benchmark; `scripts/bench.sh` in the gate covers that.

### 3. lib.rs

| Lines | Content | Goes to |
|---|---|---|
| 1-83 | mods, uses, `R` | stays |
| 84-310 | capability consts, `Caps`, `Cred` | process/caps.rs, `pub use` at root |
| 312-470 | `Signals`, `Process`, `Exit`, `Flow`, `new`, `cpu` | stays |
| 472-565 | ensure_dir … set_root | fs/setup.rs |
| 567-700 | proc_info, comm, file_path | proc/info.rs |
| 702-748 | lookup | fs/lookup.rs |
| 749-1063, 1680-1707 | exec, `Program`, zapped | process/exec.rs |
| 1064-1198 | run, ending, exit_now | process/exit.rs |
| 1199-1563 | threads, guest_loop (keep whole) | process/run.rs |
| 1565-1650 | post_mortem | process/postmortem.rs |
| 1652-1757 | `ThreadEnd`, `ENDING`, thread-locals, host helpers | stays: child modules see private root items |

### 4. Commits
1. Lead: move files (`#[path]`, the `include_str` fix). No content changes.
2. Lead: add empty area files and their `mod` lines.
3. Split lib.rs (moves, plus `pub(crate)` on methods that now cross files).
4. sys.rs: move the helpers out.
5. sys.rs: extract arms, one commit per area.
6. Docs.

**Proof**
- **Commit 1 can be all but bit-identical (tested on 5 moved files plus signal).** Build before and after with `RUSTFLAGS=--remap-path-prefix=<new dir>/=crates/engine-syscalls/src/` per folder, plus one mapping `signal/mod.rs` to `signal.rs`. `.text` had the same sha256. The only `.rdata` differences were panic line numbers in lib.rs (shifted by the added lines); symbols differed only in `.llvm.N` suffixes. Two builds of the same source differed by 2 bytes, so compare sections, not the file.
- **Real nested modules with `pub use` are not identical** (`.text` differed). They would also rename 48 of the 120 lines in `tests/wine.txt`; the rewrite would be `sed -E 's/^(futex|…)::/ipc::&/'`. With `#[path]`, 0 lines change.
- **Commits 3-5** will not be identical (not tested for lib.rs). Check:
  - the ordered list of arm patterns and guards is the same before and after;
  - each new body equals the old arm body, ignoring whitespace and commas;
  - `scripts/cross.sh clippy` and `test`;
  - then level 1/2 on Windows.
- **Wine and Linux checks do not prove the dispatcher.** I saw no unit test that runs `sys::dispatch`, and `cross.sh fixtures` runs on real Linux, not the engine. I ran neither clippy nor the tests in my experiments.

### 5. Traps
- A constant used as a match pattern (`EPIPE`, flags) with a missing import silently becomes a catch-all binding. Accept no warnings.
- `use` lines and consts local to sys.rs (23-25) must travel with their users.
- Function-local statics move with their function; thread-locals in lib.rs stay.
- `#[cfg(test)]` modules use `super::*` and move with their file.
- I found no `macro_rules!`, `no_mangle` or `global_asm` in the crate.
- Number tables stay elsewhere: sys.rs 32-50 and 68-70, `edges` (1131), strace.rs `paths`, arm64.rs.

### 6. Parallel work
- Commits 1-2: lead alone.
- Then **2 agents**:
  - A owns sys.rs and its new files (commits 4-5). Do not give two agents arms of the one match, because the areas are interleaved.
  - B owns lib.rs and its new files (commit 3). B must not add `mod` lines; step 2 did.
- A third agent can only review the equivalence checks.
- Afterwards, changing a syscall's behaviour touches its area file; only a new number touches the table.
