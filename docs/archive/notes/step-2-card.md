**Urgent, about the step 1 commit `3309336`:** it edits comment lines in `scripts/ci/conformance.sh`, `scripts/ci/gvisor.sh` and `tests/conformance/gvisor.Dockerfile`. That changes all the `hashFiles` keys: the next conformance push re-runs the LTP reference (about 9 min), and `SOURCE.md`'s hash `2caf0278…` no longer matches (now `939bca4d…`). With comment lines stripped, old and new hashes are identical. Either restore those lines before merge (keeps the caches), or accept one re-run.

## Design card (line numbers at `2a3129f`)

### Facts

**What decides a fixture result**
- One `.rs` file each: no `mod` or `include!`, nothing shared.
- Flags are written three times: `build-fixtures.ps1:17`, `cross.sh:39` and `:48`.
- `_nopie` variants and arm64 membership never change a Linux result. Both Linux loops skip `_nopie`.
- Docker setup: `--security-opt seccomp=unconfined --tmpfs /q:size=1m` (`linux-reference.yml:29`), image `alpine:3.20`, unpinned. Fixtures use its busybox, passwd and loader.
- **The Rust version belongs in the key.** `std` is linked in and decides which calls are made.

**Stability** (two runs of 55 here, stable 1.100.1, not the new 1.101.0 pin)

| | Result |
|---|---|
| Exit codes | identical; `threads` 5, `signals` 7, `sys_basic` 7 with its arguments |
| Output differs | `a64bench`, `epoll`, `futex_ops`, `pipes`, `sleeps`, `children` (stderr): timings only |
| After dropping lines with a time unit | stdout identical for all 55 |
| All output | 4.2 KB |
| strace | `vdso` hangs under it, `signals` exits 101; condensed calls differ for `vdso`, `conform`, `epoll` |

`sys_basic` passes when mounted at `/sys_basic` with `arg1` and `SB_VAR=x=1`; without them it exits 101.

**Fail here**

| Fixture | Message |
|---|---|
| `mapping` :480 | `pkey_alloc: -1, errno 22` |
| `procs` :637 | NotFound on `/sys/fs/cgroup/memory.events` (cgroup v1) |
| `rlimits` :67 | `setrlimit` returns -1 |
| `sockets` :102 | errno 97 |
| `unix` :313 | socket timeout reads back 52000 µs, not 50000 |
| `conform profile` (the gate's second variant, `init.ps1:200`) | `left: Err(95), right: Err(1)` |

**Consumers today**
- Nothing compares Windows with Linux. The gate wants `^NAME OK$` and exit 0.
- `init.ps1:126,129` also accept 0 where Linux gives 5 and 7.
- No gate step runs `a64bench` or `arch`; I saw no unit test for them either.
- No fixtures run under Wine (`fixtures_run` is not in `tests/wine.txt`). So level 0 can only ensure that a touched fixture has truth for its new key.

**LTP**
- The Linux job runs on every `crates/` push, even on a cache hit (11–20 s), to hand over the tar.
- Reference run on a miss: 517–540 s. About 200–250 s of that is the image build, 290–310 s the tests (job logs of runs 51570689591 and 51142409916).
- Both runs gave the same counts (967/383/155/1).
- The Docker command is in the workflow (`conformance.yml:31`), outside the key.

### Files and formats
- **`scripts/ci/truth.py`** (stdlib): `key SUITE [NAME]` · `check [SUITE]` · `record [--missing] [NAME…]` · `import RUN_ID`.
- **`tests/fixtures/rustc.flags`**: flags, read by all three builders.
- **`tests/fixtures/linux.json`**: image digest (`alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc`), Docker options, per-entry args, env and mount path.
- **`tests/truth/fixtures/NAME`** (also `fixtures-arm64/`, variant `conform@profile`): `key`, `exit`, `kernel`, `date`, then raw stdout. Never normalise stored data.
- **`NAME.calls.gz`**: optional, from a separate strace run; never compared or keyed.
- **`tests/truth/ltp/key`**: replaces the hashes in `SOURCE.md`.

Fixture key = SHA-256 of: format number, source (CRLF→LF), rustc version, target, flags, that entry's setup. LTP key = Dockerfile and `conformance.sh` without comment or blank lines, plus the Docker command and J. Kernel, date and Docker version are recorded, not keyed.

```
check:  for entry in (every fixtures/*.rs + variants, arm64 list, ltp):
            no file -> MISSING; file.key != key(entry) -> STALE
        truth file without a source -> ORPHAN
        ltp.txt not a subset of PASS in results.txt -> BAD
        exit 1 if anything was listed
record: refuse unless rustc == pin and docker is real Linux (never winlinux-dockerd)
        build into an empty dir; run missing entries; store only if "NAME OK"
        GitHub: print each file base64 between markers in the job log
import: read logs with gh api, write files; a person or session commits
```

### Edits
1. Add `truth.py`, `rustc.flags`, `linux.json`. In `.gitattributes`: `tests/fixtures/** text eol=lf`.
2. `build-fixtures.ps1`, `cross.sh`: read the flags. `cross.sh fixtures` uses `truth.py`.
3. `init.ps1`: a `truth.py check` step that `[gate: …]` cannot skip. `Invoke-Fixture` requires the exact stored exit code and the stored non-timing lines.
4. `gate.yml:8`: add `rust-toolchain.toml`, `tests/truth/**`, `tests/conformance/**`, `truth.py`.
5. Both reference workflows: `workflow_dispatch` only; run `record --missing`; keep `contents: read`.
6. `conformance.yml`:
   - `build` (Windows, always runs) also checks the LTP key and does `cache/restore` with `lookup-only` and `enableCrossOsArchive`, key `ltp-image-<normalised Dockerfile hash>`. It outputs `tar` and `truth`.
   - `linux`: `needs: build`; runs only if the tar is missing or truth is missing. It builds and saves the image, and runs the reference only if truth is missing.
   - `windows`: `if: !cancelled() && build succeeded && linux in (success, skipped)`, plus the message filters. It takes the tar from the artifact or cache (`fail-on-cache-miss`) and results from `tests/truth/ltp/results.txt`, or the fresh ones when just recorded. A missing truth turns it red at the end.
7. `ltp.Dockerfile`: pin `ubuntu:24.04@sha256`. The base and apt packages can drift, so a rebuild after eviction may not be the programs behind the stored results.

So eviction costs one image build of about 4 min and no test run. A job cannot use the cache API in its `if`, hence the lookup in `build`. A separate check job on Ubuntu would itself be a Linux job.

### Traps
- A skipped `needs` job skips its dependents, so LTP would silently not run.
- `conformance.yml:110` flags only tests that ran and failed. A pinned test that never ran passes. Today `ltp.txt` is a subset of the stored PASS list; `check` must keep it so.
- `cross.sh:47` and `build-fixtures.ps1:23` rebuild on source mtime only. A new flag or toolchain would record a stale binary under a new key.
- `cross.sh:56` and `linux-reference.yml:39` ignore the exit code.
- Linux truth uses unconfined seccomp; most gate steps use the default profile, and some use other mounts. Truth covers only the recorded setup.
- Actions caches are visible only to their own branch and the default branch.

### Checks that prove it
1. `check` is green. A one-byte source edit lists exactly that entry; a flag change lists all; a CRLF copy or a comment edit in `conformance.sh` lists none.
2. A second recording differs only in date, kernel and timing lines.
3. A `crates/`-only push: `linux` shows skipped, all 10 shards run, no reference workflow starts.
4. After an image key change: image build, no "Reference run".
5. A falsified exit code in a truth file turns the gate red.

### gVisor (note only)
- Nothing is in git. Results sit in the cache `gvisor-ref-*` and a 7-day artifact; `gvisor.yml:57` prints counts and reasons only.
- To store: add `PACK=1` there, import through `gvisor.sh unpack`, and key on the normalised Dockerfile, script, Docker command and J.
- Measured at `6de103a`: build 752 s plus reference 699 s.

### Open questions
1. Bootstrap needs one GitHub dispatch for the five plus `conform@profile`, and one for arm64 (the user's rule from memory: use few Actions).
2. Keep call traces now, or leave them to step 3 (`affected.py`)?
3. The cross-OS cache restore is untested. The cache API gave 403 here, so I could not check what is cached.

**Environment:** I edited, committed and started nothing on GitHub, and removed my worktree. I added both musl targets to the `stable` toolchain and pulled `alpine:3.20`. Adding a target to `1.101.0` failed with "missing manifest" (probably still installing), so check that toolchain. Run outputs are in `/tmp/claude-0/s/099615313843/scratchpad/fx/`.
