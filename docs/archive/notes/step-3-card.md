# Design card: step 3 (one build, affected.py, status table, guard set)

Research only: nothing edited, committed, pushed or started. My worktree `r3` is removed. The `r2` and `r4` worktrees aren't mine and are untouched. Paths are under `/home/user/Linux-Docker-for-Windows/`, at 2a3129f.

## 1. Facts

**Gate, run 51782031590** (job 160083459952): 17 min 47 s. Setup and checkout 7 s, toolchain 32, Gate step 995, Speed 23, Defender 2, everything else under 10 s together.

| init.ps1 part | Time (s) |
|---|---|
| **prep, serial (wall 643)** | |
| unit-tests (includes the debug compile) | 294.7 |
| build-release | 136.1 |
| build-fixtures | 87.6 |
| clippy / fmt | 60.1 / 2.6 |
| 12 pulls | 58.1 |
| **3 shards (wall 352)** | |
| shard 1: 69 steps / shards 2 and 3: 36 each | 351 / 75 / 75 |
| of all shards: s5 cargo tests (dockerd 159.9, containerd 17.5) | 177 |
| 15 s5 curl/CLI steps (volume-postgres 64.1) | 92 |
| 52 fixture steps | 109 |
| 72 other steps (images) | 122 |

- 122 of 158 steps take under 3 s (84 s together). No benchmark in `init.ps1`; `bench.sh` is the Speed step.
- **conformance 51782031574:** build 134 s (cargo 123), Linux job 20 s (cached), 10 shards 58–130 s.
- **containerd 51782031513:** two builds (167 s, 171 s) for 10–12 s of testing.
- **34 sweep logs:** toolchain and crate download median 37 s, dependencies before the first own crate 21 s, own crates 73 s, total 135 s. Sweeps of 18–20 images: 219–552 s.

**Cargo cache: don't.** A release build would save at most about 30 s, minus restore and save. Checkout resets mtimes, so own crates rebuild anyway. The debug compile/run split isn't measurable from the job log. From my own knowledge, unverified (docs.github.com doesn't resolve here; it would need allowing in the session's network settings): 10 GB per repo, evicted least recently used and after 7 idle days; a branch reads its own and the default branch's caches, not siblings'. Big caches could evict the LTP and gVisor references. The cache API is blocked by the proxy (403).

**Level 1 estimate (not measured)**

| Part | Time |
|---|---|
| plan (ubuntu) | 20 s |
| build (Windows: cli-runner, docker-api); fixtures on ubuntu in parallel | 3 min |
| then gate without fmt, clippy, unit tests, s5 (pulls 56 s, shards about 90 s) | 3.5 min |
| in parallel: 20 images on 2 runners | 2–5 min |
| **total** | **7–9 min** (8–13 with one sweep runner) |

The second sweep runner costs a little more runner time, against the user's "use few Actions". I still recommend it, for the 10-minute goal.

## 2. `.github/workflows/ci.yml`

| Job | Runs when | Does |
|---|---|---|
| `plan` | every push, dispatch | outputs level, gate_only, names, s5, ctr, ltp |
| `fixtures` (ubuntu, pwsh) | gate or unit tests run | `build-fixtures.ps1`, `RUSTUP_TOOLCHAIN=stable`, uploads `fixtures` |
| `build` (windows) | anything runs | **the only release build**; uploads exes as `winlinux` (add `-p containerd-shim` if ctr) |
| `gate` | L1, L2, `[gate:]` | downloads both into `target/`; all present steps: audit, `init.ps1 -Stage 6`, Speed, lsass, imports, Defender, hang watch, annotations |
| `sweep (0,1)` | L1, L2, `[sweep:]` | `SHARD=i/2 sweep.sh -j 2` |
| `ctr` ×2 | L2, or shim files changed | `containerd-test.sh` with the artifact |
| `ltp-linux`, `windows (0–9)` | L2 | as today, minus their build; keep the cache key and artifact names |
| `tested` | `always()`, level ≥1 | fails unless every planned job is `success` (skipped is not) |

**Level:**
- Dispatch: input (default 2), plus `names`.
- Push to main, or `[level: 2]`: 2.
- `[gate:]` / `[sweep:]`: only those, both if both; `[trace]` stays.
- Otherwise on claude/**: 1 if engine paths changed since the base, else nothing.

**Base:** the newest ancestor with a green `tested` check, else the merge-base with main (needs history and `checks: read`). Do not use `github.event.before`: a cancelled run's changes would be lost.

**No workflow-level `paths:`**, because `[sweep:]` works on any commit today.

**Engine paths:** `crates/**`, `Cargo.*`, `vendor/**`, `rust-toolchain.toml`, `tests/{fixtures,java,kernel-files.txt}`, the gate and sweep scripts, `ci.yml`. Today's gate filter misses `Cargo.toml`, `vendor/`, `kernel-files.txt` (compiled in, `procfs.rs:1005`) and `fs-races.sh`.

**What can't use the artifact:** unit, dockerd and containerd-shim tests compile their own debug binaries (`CARGO_BIN_EXE_*`, `tests/api.rs:27`, `e2e.rs:323`). `run_fixtures.rs:10` needs only `target/fixtures`. The s5 tests use the release `winlinux.exe` via `WINLINUX_EXE`. So it is one release build plus one debug test compile, both in the gate job at L2. L2 stays about 18 min wall.

**Workflows:**
- Delete `gate`, `conformance`, `containerd`, `sweep`.
- `gvisor` and `probe` stay manual or path-triggered, with their own builds.
- The reference workflows are step 2's business.

**Dispatch** of `ci.yml` needs the file on main (my knowledge, unverified), so before the merge use `[level: 2]`.

**Weaker than today, as PIPELINE §3.1 intends:** ordinary claude pushes lose LTP, containerd, unit tests, dockerd tests and clippy until L2. I suggest L1 adds the s5 curl/CLI steps when `crates/docker-api` changed.

## 3. `scripts/affected.py`

A recording is gzip JSON: `calls: [[name, paths, fdkind, options], {outcome: line}]`, plus `threads`. 243 recordings, 288 sweep tests.

```
affected.py CALL[:OPTION]... | --diff BASE [--calls-from-log BASE] [--pick 20]
load name->images from tests/record/*.gz
for c in calls:
    if c not in sysno.rs: exit 2                       # a typo must never mean "no image"
    if c in diverge.NOISE or {exit, exit_group, rt_sigreturn}: ALL
    else: images[c]                                    # may be empty: say so
--diff: a changed line inside an arm of fn call() (sys.rs:1392-3461) -> that arm's numbers -> names
        anything else under the engine paths -> ALL
pick: guards(12)
    + up to 8 whose LAST RESULT IS PASS, wall <= 100 s,
      ordered: uses a named call, stalest, rarest match, fastest
      (ALL: stalest of the core set)
```

- **The diff says little.** Of 47 source commits visible here, 33 touch a shared or high-risk file and 3 only `sys.rs`. Only 3 of 62 modules (splice, xattr, sched) are used by `sys.rs` alone. The real input should be a `Calls:` trailer from the cause card, added to whatever the diff yields.
- `NOISE` includes `madvise`, `brk`, `clock_gettime` and `futex` (`diverge.py:22`).
- Also dropped from recordings: IPv6 sockets, `/sys/fs/cgroup` calls, EAGAIN/EINTR outcomes, calls that never returned. So a list is a lower bound.
- Tests without a recording are "unknown", not "unaffected".
- Fixtures use libc and raw numbers, so no reliable call list until step 2 stores traces. L1 runs them all anyway.

## 4. `tests/status.tsv`

Columns: `suite test result commit when engine def stale`.

- **engine** = hash of `git ls-tree -r HEAD` over the engine paths, without `crates/*/tests`. CI prints `ENGINE <hash>`, so stale is just "hash differs". No history needed, so shallow clones and merges are fine.
- **def** = hash of the test's `sweep.sh` line, or its `init.ps1` line plus fixture source.
- A missing hash counts as stale, never fresh. This marks nearly everything stale after any engine commit, which is truthful. Put the hash the column was computed against in the header.
- `scripts/status.py` (from `sweep-history.py`) is run by the lead, reads job logs with `gh api` (works here), and is committed with `[skip ci]`. CI needs no write permission.
- **images:** `PASS|FAIL|PULL-FAIL name`; today `PULL-FAIL` is dropped (`sweep-history.py:53`), leaving an old PASS.
- **gate and fixtures:** `ok name (…)`, `FAIL name`, `HANG name`.
- **LTP:** add one line to Compare: `sed 's/^/RESULT ltp /' out/results.txt`, plus the rerun-alone outcome.
- List runs with `actions/runs`, not `workflows/sweep.yml/runs`, since that file goes away.

## 5. Guards (`tests/guard-set.txt`)

Each passed its last run at or after 34d314a (the layout change). "run/wall" is seconds without and with the pull.

| Image | run/wall | Passed at |
|---|---|---|
| scylla | 14/23 | 34d314a |
| pihole | 6/13 | 34d314a |
| ravendb (.NET) | 16/27 | 34d314a |
| tsan | 3/38 | 34d314a |
| gorace (Go) | 18/37 | 34d314a |
| gradle | 11/32 | d702c5e |
| erldist | 1/4 | ae3ae9c |
| firefox | 5/30 | ae3ae9c |
| makepkg | 21/53 | ae3ae9c |
| openmpi | 3/22 | e9800fd |
| sshd | 2/5 | ed02f65 |
| mono (rewriter and JIT) | 11/33 | eb318e8 |

- Together: 58.7 % of shared behaviours, 317 s wall.
- The top 12 of `core-set.txt` reach 77.8 %, but include failing and never-run images (selenium, stressipc, couchbase, pulsar, stressproc).
- Most guards have a single pass since the change, so stability is unproven. None necessarily ran on today's exact engine.

## 6. Edits and checks

| File | Change | Proof |
|---|---|---|
| `scripts/init.ps1` | `GATE_PREBUILT` skips both build steps; `GATE_LEVEL=1` check in `Test-Skip` before the `GATE_ONLY` line | L2 log has the same 158 steps minus 2 builds |
| `scripts/ci-plan.py` (new) | level and names logic | table-driven local test with real messages |
| `scripts/affected.py`, `status.py`, `tests/status.tsv`, `guard-set.txt` (new) | §3–5; retire `sweep-history.py`, `sweep-windows.tsv` | `fcntl` matches a `zcat` grep; `futex` gives ALL; a typo errors; rows match the old table |
| `ci.yml` (new), four workflows deleted | §2 | one `cargo build --release` per SHA; L1 `updated_at − created_at` ≤ 10 min |
| `HANDOFF.md` §9–10, `PIPELINE.md`, `CLAUDE.md` | new commands and tags | no reference to old workflows left |

**Only a GitHub run can verify:** artifact layout, Linux-built fixtures on Windows, prebuilt `init.ps1`, lsass audit, skip/needs behaviour, base lookup, cancellation, L1 time, dispatch after merge.

## 7. Traps that would silently weaken a check

1. **Imports check** (`gate.yml:113`): with no exe, grep errors, `|| true` leaves it empty, and it **passes**. Assert the files exist first. Defender (`:122`) likewise scans nothing quietly.
2. **Speed baseline** (`gate.yml:81-88`): run 51533863683's artifact goes on **2026-12-31**, and `continue-on-error` hides it. Use the last main run's artifact with longer retention. `probe.yml`'s artifact goes 2027-01-01.
3. **Do not express L1 as a `GATE_ONLY` lookahead:** `init.ps1:355` tests `-like '*s5-*'`, so the regex text would enter the s5 block and start dockerd.
4. **lsass audit** must stay ahead of any exe in the gate job. Keep names and paths, or the `winlinux|\\target\\` match misses.
5. **Sweep "All passed"** (`sweep.yml:53`) doesn't count: require one PASS per requested name, and handle an empty shard.
6. **A known failure picked automatically** (crac, stressproc, …) keeps L1 red until ignored.
7. **`[skip ci]` on a batch's head** tests nothing (as 56bd94d would). The base rule catches up on the next push.
8. **Concurrency:** group by ref and level, so a later push doesn't cancel an L2 run.
9. **Annotations:** keep jobs separate (per-step and per-job caps).
10. **Building only cli-runner and docker-api together** no longer proves each crate builds alone; `cross.sh clippy` at L0 still does.

From user memory (also in HANDOFF §9): use few Actions and never run all ~150 images; hence the 20-image cap.
