# Development pipeline: what went wrong, and how we work from now on

Written 2026-12-25. Status: **adopted by the user on 2026-12-25**. The rules (cause card, agents, order of work, limits on GitHub) hold now.

- Who else uses a call: `scripts/ci/affected.py CALL...`. Which tests pass, and which of those results are stale: `tests/status.tsv`.
- Level 0: `scripts/dev/cross.sh clippy`, `test`, `fixtures`; `scripts/ci/truth.py check`. Levels 1 and 2: `.github/workflows/ci.yml` (`HANDOFF.md` §8).
- Rules for agents: `docs/agent-brief.md`.

Evidence: all 332 workflow runs on GitHub (2026-12-21 to 25), the logs of 42 gate runs, the 243 Linux recordings, and the git
history that a shallow clone holds (326 commits). "Tip" is `claude/cool-ritchie-6u3351` at `d702c5e`, which is 11 commits ahead of `main`.
Not measured: time spent on the Windows machine before 2026-12-24, and the time of the agents themselves.

## 1. Findings

1. **We do not know how many images run today.** Of the 282 tests in `tests/status.tsv` (then `tests/sweep-windows.tsv`) (updated by hand with the sweep of `d702c5e`):

   | Last result on Windows | Images |
   |---|---|
   | passed after the memory layout changed (`34d314a`) | 92 |
   | passed, but only on an engine from before that change | 143 |
   | failed at `7b0abb8`, the push that broke 58 images; not run again since it was repaired | 39 |
   | failed at their last run: `crac`, `tcpdump`, `fio`, `stressproc`, `stressipc` | 5 |
   | never run: `couchbase`, `pulsar`, `yugabyte` | 3 |

   The 39 passed one push earlier and probably pass again, but nobody has checked. `HANDOFF.md` reads as if nearly everything passes.
2. **The last complete check is old.** LTP and containerd last ran at `107251f`. The last gate that was both complete and green was `3659f6e`. `107251f` ran all steps and failed one; the pushes after it ran selected steps only.
3. **The images are not the main cost.** 2,805 runner minutes in five days:

   | Workflow | Minutes | Share |
   |---|---|---|
   | gate | 817 | 29 % |
   | conformance (LTP) | 618 | 22 % |
   | sweep (images) | 350 | 12 % |
   | gvisor | 342 | 12 % |
   | linux-reference and arm64-reference | 328 | 12 % |
   | probe | 197 | 7 % |
   | containerd | 153 | 5 % |

4. **The behaviour checks are cheap; what surrounds them is not.** 117 of the gate's 158 steps take less than 3 s, 77 s together. Unit tests (246 s), dockerd tests (161 s),
   the release build (125 s), the postgres volume (81 s) and building fixtures (75 s) make up most of the rest.

## 2. Root causes

| Observation | Root cause | Evidence |
|---|---|---|
| 1. Too many containers, hours of testing | Tests are chosen by hand in commit messages, not from what changed. Each workflow builds the engine again, without a cache | 152 builds of 70 commits. 40 images cover 96 % of the system call behaviour that two or more images share; 20 cover 87 % |
| 2. Fixes break older fixes | Regressions are found after the push, on Windows, or only when the next full run comes. Shared code (instruction rewriter, memory layout, ports) has no list of what depends on it | 23 times a gate step went from green to red. 6 of them came from one commit (`7b0abb8`); about 4 were tests that raced or a runner that stalled |
| 3. Agents are not used fully | Two files are in everybody's way, and there is one queue for Windows | Of 205 engine commits, 73 touch `lib.rs` and 71 `sys.rs` of `engine-syscalls`. The dispatcher is one `match` of about 2,070 lines |
| 4. Trial and error | A fix may start without a named cause, and nothing asks which other programs use the changed call | 34 image sweeps and 16 probe runs in two days. For SQL Server, three wrong ideas came before the trace that showed the cause (F151) |
| 5. No ground truth | It exists for images, but not for fixtures, LTP and gVisor: those results live in caches and artifacts that expire | 3,287 fixture runs on Linux had only 158 different inputs: **95 % asked a question that was already answered**. arm64: also 95 % |
| 6. File structure | `crates/` already is the usual layout. The clutter is around it, and inside `engine-syscalls` (62 modules in one folder) | Generated diagrams, session leftovers and a compiled Python file are in git; an 881 KB document lies in the root |
| 7. Cluttered testing, same place again | Seven suites, four places that hold results, and a status that people write by hand | The handoff says 197 tests and 154 recordings; the tree has 282 and 243 |

Two observations need a correction:

- **Fixes do come with tests.** 65 of 77 engine fixes changed a test as well. What is missing is running the *other* tests before the push.
- **The project did not stand still.** LTP went from 575 to 918 passing tests, and gVisor from 4,549 to 11,090 cases. It felt like circles because the
  feedback came late and because results went stale without anyone noticing.

One more cause, found on the way: `rust-toolchain.toml` says `stable`, without a version. With Rust 1.100.1, clippy refuses `userland.rs` as it stands, so the gate can turn red without a change of ours.

## 3. New pipeline

    research (parallel) -> cause card -> change (parallel, worktrees) -> level 0 here -> merge queue
                                                                                           |
       status table (generated) <- level 2 before main <- level 1: one Windows run per batch

### 3.1 Three levels of testing

| Level | When | What | Where | Time |
|---|---|---|---|---|
| **0** | each change | format, clippy, unit tests under Wine, touched fixtures on Linux and in the engine itself (`truth.py engine NAME`, D191), `corpus.sh` if the rewriter changed | cloud container | 1 to 3 min. Measured: check 1 s, unit tests 65 s and release build 39 s after a change, all fixtures on Linux 48 s |
| **1** | each batch of merged changes | one build; all fixtures and short gate steps; 12 guard images (`tests/guard-set.txt`); images that use what changed, at most 20 in all | one run on GitHub: build, gate, two runners for images | aim: 10 min |
| **2** | before `main`, at most once a day | full gate, dockerd, containerd, LTP, 20 images: the stalest of the core set first | GitHub | 21 min |

- **Core set: 40 images** chosen by coverage, not by popularity: `tests/core-set.txt`, made by `scripts/dev/core-set.py`. The other recordings stay in the repository; their images run only if a change concerns them.
- gVisor runs by hand, when a whole area changed.
- A new image is added only if its Linux recording shows behaviour that no recorded image has. Otherwise it costs time and proves nothing.
- Never more than 20 images in one run, as agreed.

### 3.2 Linux truth, stored once

`tests/truth/<suite>/<name>` holds output, exit code, condensed system calls, kernel version and date. Its key is a hash of everything that decides the result:
fixture source and build flags, or image digest and command, or the LTP Dockerfile and script.

- Same key: Linux is **not** asked again. New key: only that entry is recorded.
- `scripts/ci/truth.py` does this. Recording happens in the cloud container. Five of 55 fixtures (`mapping`, `procs`, `rlimits`, `sockets`, `unix`) fail there because of its kernel or processor and need GitHub's Linux runner.
- The 243 image recordings (18 MB) move in as they are. LTP and gVisor results are small and go in too; their programs do not.
  LTP's are in `tests/truth/ltp`. gVisor's have to be recorded once more, about 25 minutes.
- The reference workflow starts by hand only, and records only what is missing.

### 3.3 No fix without a cause card

Research comes first: the code and its callers, our own documents, the stored Linux results, and where behaviour of Linux or Windows matters the man pages,
the kernel's or Microsoft's documentation, or how gVisor and Wine solve it (read only, no code is copied). Name the sources. If that does not settle the cause, measure.

Before code changes, the agent writes five lines, which go into the commit message:

1. **Cause:** the call, what Linux answers, what we answer. "It crashes" is not a cause.
2. **Proof:** the trace line or fixture that shows it.
3. **Change:** files, and which rule of `HANDOFF.md` §4 it touches.
4. **Who else uses this:** output of `scripts/ci/affected.py CALL`, which lists the recorded images and fixtures that use the call.
5. **Check:** the fixture that fails before the change and passes after it.

The commit ends with `Calls: NAME, NAME` (or `all`, `none`), the calls whose behaviour it changes. A run is planned and results become stale by that line; without it the change concerns everything.

Two failed attempts on the same cause: stop, improve the trace, and only then go on. A change to the rewriter, the memory layout, fork or ports counts as
high risk: it goes alone into a batch, never together with others.

### 3.4 Three to five agents and one lead

| Phase | Who | Rule |
|---|---|---|
| Research | 3 to 5 agents at once, reading only | each returns a cause card, not code |
| Plan | lead | compares the cards; two that touch the same files go to one agent or one after the other |
| Change | the same agents, each in its own worktree | one area each: files, network, processes and signals, memory and CPU, Docker |
| Hand-in | agent tells the lead | level 0 green, card, commit. Agents never push |
| Merge | lead | one branch at a time, level 0 after each |
| Batch | lead | one level 1 run. Red: the cards say which change concerns the failed step; take it out, let the rest go on |

- `sys.rs` holds only the table: a change of what a call does touches the file of its area, so two agents meet there only when both add a call.
- One container has 4 cores and 15 GB. Research scales to five agents there; for building, 2 or 3 at once, or one cloud session per agent.
- Different agents need different bugs. Parallel agents that all chase one failure overwrite each other's work; Anthropic saw exactly this when agents built a C compiler,
  and solved it with a known-good reference that split the problem. Our stored Linux truth plays that part.

### 3.5 One status, written by a program

`tests/status.tsv` lists each test with its last result, commit and date, and marks a pass as **stale** once an engine change concerned it (`scripts/dev/status.py`, from the logs of the runs).
`HANDOFF.md` links to it and holds no numbers of its own.

**A step is done when its check is green at the commit that is to be merged**, not at some earlier one.

## 4. File structure

    CLAUDE.md  HANDOFF.md                   entry points, HANDOFF under 120 lines
    crates/                                 as now
      engine-syscalls/src/{fs,net,process,memory,ipc,signal,time,proc}/
    tests/{fixtures,truth,conformance}/
    scripts/{ci,dev,debug}/
    docs/
      PIPELINE.md  ARCHITECTURE.md  REMAINING.md  agent-brief.md  docker-api.md  containerd.md
      archive/                              not needed for the present goal

Moved on 2026-12-25 (step 1). Older texts name the old places:

| Until then | Now |
|---|---|
| `Native Linux Containers on Windows.md` | `docs/archive/original-design.md` |
| `docs/HANDOFF-archive.md`, `docs/FASTER.md` | `docs/archive/`; what still holds of FASTER is §8 here |
| `docs/research/REMAINING.md`, the rest of `docs/research/` | `docs/REMAINING.md`, `docs/archive/research/` |
| `docs/S5-docker-api.md`, `docs/S5-containerd.md` | `docs/docker-api.md`, `docs/containerd.md` |
| `.harness/notes/agent-brief.md`, other notes | `docs/agent-brief.md`, `docs/archive/notes/` |
| `.archify/`, `.harness/{sweep,ci-mem,ctr2}` | `docs/archive/` |
| `scripts/NAME` | `scripts/ci/` (what a runner runs), `scripts/dev/` (build, check, record), `scripts/debug/` (find a cause) |
| `tests/record`, `tests/sweep-linux.tsv` | `tests/truth/images`, `tests/truth/images/linux.tsv` |
| `tests/sweep-windows.tsv` | `tests/status.tsv` |

`engine-syscalls/src/` followed in step 4. Moves and changes of content never share a commit, so that history stays readable.

## 5. Order of work

No new images and no features until step 5 is done.

| Step | What | Done when | State |
|---|---|---|---|
| 0 | Merge the 11 commits of `claude/cool-ritchie-6u3351`. Everything below would conflict with them otherwise | one full level 2 run is green at that commit | done 2026-12-25: `main` at `2a3129f`, gate, LTP (918) and containerd green; the red step `s3-postgres` was a fault of the test (F168) |
| 1 | Move files (§4, without `engine-syscalls`), pin the Rust version, take generated files out of git | level 0 green, no old path left | done 2026-12-25: level 0 green; the exes are the ones of `2a3129f` but for their time stamps, so its full run counts for them |
| 2 | Truth store and its check; fixtures first, then LTP | a push without a new key starts no Linux job | done 2026-12-25: [run 51810306148](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51810306148) found all keys and started no Linux job; design: `docs/archive/notes/step-2-card.md` |
| 3 | One workflow with one build; `affected.py`; status table; core set | each commit is built once; level 1 takes 10 min or less | done 2026-12-25: the same run built once and took 7:49 min (build 4:53, then the gate 2:36 next to 20 images 2:54). One gate step was red by a fault of the test (F172); design: `docs/archive/notes/step-3-card.md` |
| 4 | Split `sys.rs` and `lib.rs` by area, without a change in behaviour | LTP, fixtures and guard images give the same results as before | done 2026-12-25: full [run 51829210698](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51829210698) at `a4668cb` is green: gate, LTP 918 as before, containerd, 20 images. Plan: `docs/archive/notes/step-4-card.md` |
| 5 | Run the images of the core set without a result from the present engine, at most 20 per run; look at the 3 that fail (`crac`, `stressipc`, `stressproc`) | each has a result from the present engine, each failure a cause card | done 2026-12-25: 38 of 40 pass on the present engine ([run 51831967533](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51831967533)), `stressipc` and `stressproc` among them; cards of the other two: `rspamd` F180, `crac` F182 |
| 6 | Development goes on with 3 to 5 agents, in batches of 3 to 5 causes | each cause of the batch is fixed and merged, or has a card that says what blocks it | **next**: batch 1 (F180, F181, F182, F170, F183, and F185 found with it) is fixed and green at level 1 ([run 51843513147](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51843513147), 20 of 20 images). [Full run 51846261159](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51846261159): all green but `unit-tests`, a fault of the test, repaired and green in [run 51848816310](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51848816310). Merged into `main` with the user's consent. Batch 2 (F169, F184, F188, the arm64 fixtures, the 35 images of `7b0abb8`): fixed, gate green ([run 51911210191](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51911210191)), waits for its full run (due from 2026-12-26 20:51 UTC). Batch 3 (`docs/PROBLEMS.md`): in `main` by the user's order before its run on Windows; level 1 green since ([run 51980904449](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/51980904449), 20 of 20 images), [full run 52007453549](https://github.com/ArnavJade/Linux-Docker-for-Windows/actions/runs/52007453549): all green but one fixture of the gate, `socktimeo` (P43, cause not known, not seen again in 73 runs); not merged. Batch 4 (branch `tools`) is built, level 0 green |

What this does not solve: only Windows shows how the engine behaves, and we have it only on GitHub, minutes away. A Windows machine that a session can use
directly would shorten that wait more than anything else on this page.

## 6. Limits of this analysis

- Coverage counts kinds of system calls, options and outcomes. It does not see timing, data or the instruction rewriter, which caused the worst regression. The rewriter has its own check, `corpus.sh`.
- The recordings leave out calls such as `futex` on purpose, because their results depend on timing. For those, `affected.py` must answer "all images", not "none".
- "Behaviour that two or more images share" leaves out what a single image does. Such an image is still needed for that behaviour.
- The engine under Wine (D191) shows our logic, not Windows: no sandbox, coarser timers, another network stack. What passes there still needs level 1; what fails there may be Wine (`tests/truth/wine.txt`).
- Level 1 leaves out `unit-tests`: what only fails there (`run_fixtures.rs`) shows at level 2. After a change of that file or of what `/proc/self` shows, run it: `[gate: ^unit-tests$]`, about 10 min.
- Measured: level 1 took 7:49 and 9:48 min, of which the build took 4:53 and 6:43; level 2 took 21 min (build 5, gate 16).

## 7. Sources

- Anthropic, *Building a C compiler with a team of parallel Claudes*: <https://www.anthropic.com/engineering/building-c-compiler>
- gVisor, rules for agents (behaviour of Linux is what tests show, own worktrees): <https://raw.githubusercontent.com/google/gvisor/HEAD/AGENTS.md>
- Facebook, *Predictive test selection*, on running a third of the tests (from the published summary): <https://engineering.fb.com/2018/11/21/developer-tools/predictive-test-selection/>
- matklad, *Large Rust Workspaces*, flat `crates/` folder (from a search summary, the page could not be opened here): <https://matklad.github.io/2021/08/22/large-rust-workspaces.html>

## 8. Tools that find a cause

What still holds of `docs/archive/FASTER.md` (experiments E1 to E6, with what each was tried on).

| Tool | What it does |
|---|---|
| `scripts/dev/corpus.sh [IMAGE...]` | Checks the instruction rewriter against real programs, without Windows: `torn` (a patch begins inside an instruction) is always a mistake; look at each `missed` with `objdump`, so far all were data or offsets of jumps. **Before every push that touches `crates/engine-cpu`** |
| `scripts/dev/record.sh NAME...` | Runs tests of `sweep.sh` in Docker under `strace` and keeps what passed as `tests/truth/images/NAME.gz`; `list.tsv` there has digest and date. Needed again only if the test's line changes. `RMI=1` removes images, `-o DIR` keeps the whole trace |
| `winlinux run --strace` | Each call with paths, files, arguments, result, process and thread. `winlinux: busy PID TID`: a thread that makes no call for 15 s and does not sleep says where it is; so do the first two faults that a program handles itself, and the last one if it ends with an error |
| `scripts/debug/diverge.py LINUX OURS` | 1. calls with an outcome they never had on Linux, 2. programs that end in another way or hang, 3. programs that ran on one side only. `sweep.sh` does this by itself for a test that fails |
| `scripts/debug/diverge.py --files tests/truth/images/*.gz` | The files of `/proc` and `/sys` that images look for; `tests/kernel-files.txt` keeps those, a unit test looks for each here |
| `[gate: ...]`, `[sweep: ...]`, `probe` | One question to Windows (`HANDOFF.md` §8) |

- The report says too little? **Make the report better before the next guess**: for SQL Server that ended three rounds of guessing.
- Group before fixing: failures with the same first difference are one bug.
- Limits: `diverge.py` compares outcomes, not data; its first item is not always the cause; a tag such as `nginx:latest` moves on (compare the digest); a trace changes timing, so races can hide (F95).
- The images use 194 different system calls, and all exist here. A new image that fails is rarely a missing call; expect wrong behaviour of one that is there.
- A cloud container has no internet inside containers, and quay.io, Red Hat's registry and the layers of ghcr.io are blocked: such tests cannot be recorded there.
