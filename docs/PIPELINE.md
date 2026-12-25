# Development pipeline: what went wrong, and how we work from now on

Written 2026-12-25. Status: **adopted by the user on 2026-12-25**. The rules (cause card, agents, order of work, limits on GitHub) hold now.
The tools it names (`scripts/affected.py`, `tests/status.tsv`, level 1 as one workflow) do not exist until their step in §5 is done; until then:

- Who else uses a call: `for f in tests/record/*.gz; do zcat "$f" | grep -q CALL && basename "$f" .gz; done`, and grep `tests/fixtures`.
- Level 1: one push with `[gate: REGEX]` and `[sweep: NAMES]` in the message (`HANDOFF.md` §10).
- Level 2: a push that touches `crates/`, with neither of them in the message of its last commit. Its images separately: `gh api -X POST repos/OWNER/REPO/actions/workflows/sweep.yml/dispatches -f ref=BRANCH -f 'inputs[names]=NAMES'`.
- Which images pass: `tests/sweep-windows.tsv`, with the commit of each result.
- `.harness/notes/agent-brief.md` is older than this page: its rules for code and commits hold, its start (`s14`, the Windows machine) does not.

Evidence: all 332 workflow runs on GitHub (2026-12-21 to 25), the logs of 42 gate runs, the 243 Linux recordings, and the git
history that a shallow clone holds (326 commits). "Tip" is `claude/cool-ritchie-6u3351` at `d702c5e`, which is 11 commits ahead of `main`.
Not measured: time spent on the Windows machine before 2026-12-24, and the time of the agents themselves.

## 1. Findings

1. **We do not know how many images run today.** Of the 282 tests in `tests/sweep-windows.tsv` (updated by hand with the sweep of `d702c5e`):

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
| **0** | each change | format, clippy, unit tests under Wine, touched fixtures against stored Linux truth, `corpus.sh` if the rewriter changed | cloud container | 1 to 3 min. Measured: check 1 s, unit tests 65 s and release build 39 s after a change, all fixtures on Linux 48 s |
| **1** | each batch of merged changes | one build; all fixtures and short gate steps; 12 guard images; images that use what changed, at most 20 in all | one Windows runner | aim: 10 min |
| **2** | before `main`, at most once a day | full gate, dockerd, containerd, LTP, 20 images: the stalest of the core set first | GitHub | about 40 min |

- **Core set: 40 images** chosen by coverage, not by popularity: `tests/core-set.txt`, made by `scripts/core-set.py`. The other recordings stay in the repository; their images run only if a change concerns them.
- gVisor runs by hand, when a whole area changed.
- A new image is added only if its Linux recording shows behaviour that no recorded image has. Otherwise it costs time and proves nothing.
- Never more than 20 images in one run, as agreed.

### 3.2 Linux truth, stored once

`tests/truth/<suite>/<name>` holds output, exit code, condensed system calls, kernel version and date. Its key is a hash of everything that decides the result:
fixture source and build flags, or image digest and command, or the LTP Dockerfile and script.

- Same key: Linux is **not** asked again. New key: only that entry is recorded.
- Recording happens in the cloud container. Five of 53 fixtures (`mapping`, `procs`, `rlimits`, `sockets`, `unix`) fail there because of its kernel or processor and need GitHub's Linux runner.
- The 243 image recordings (18 MB) move in as they are. LTP and gVisor results are small and go in too; their programs do not.
  **LTP is stored already** (`tests/truth/ltp`, taken from an artifact that would have expired on 2027-01-01). No workflow reads it yet. gVisor's has to be recorded once more, about 25 minutes.
- The two reference workflows then start by hand only.

### 3.3 No fix without a cause card

Research comes first: the code and its callers, our own documents, the stored Linux results, and where behaviour of Linux or Windows matters the man pages,
the kernel's or Microsoft's documentation, or how gVisor and Wine solve it (read only, no code is copied). Name the sources. If that does not settle the cause, measure.

Before code changes, the agent writes five lines, which go into the commit message:

1. **Cause:** the call, what Linux answers, what we answer. "It crashes" is not a cause.
2. **Proof:** the trace line or fixture that shows it.
3. **Change:** files, and which rule of `HANDOFF.md` §4 it touches.
4. **Who else uses this:** output of `scripts/affected.py CALL`, which lists the recorded images and fixtures that use the call.
5. **Check:** the fixture that fails before the change and passes after it.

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

- `sys.rs` and `lib.rs` must be split first (§5, step 4), or the agents collide there.
- One container has 4 cores and 15 GB. Research scales to five agents there; for building, 2 or 3 at once, or one cloud session per agent.
- Different agents need different bugs. Parallel agents that all chase one failure overwrite each other's work; Anthropic saw exactly this when agents built a C compiler,
  and solved it with a known-good reference that split the problem. Our stored Linux truth plays that part.

### 3.5 One status, written by a program

`tests/status.tsv` lists each test with its last result, commit and date, and marks a pass as **stale** once an engine change concerned it.
`HANDOFF.md` links to it and holds no numbers of its own.

**A step is done when its check is green at the commit that is to be merged**, not at some earlier one.

## 4. File structure

    README.md  CLAUDE.md  HANDOFF.md        entry points, HANDOFF under 120 lines
    crates/                                 as now
      engine-syscalls/src/{fs,net,process,memory,ipc,signal,time,proc}/
    tests/{fixtures,truth,conformance}/
    scripts/{ci,dev,debug}/
    docs/
      PIPELINE.md  ARCHITECTURE.md  REMAINING.md  docker-api.md  containerd.md
      archive/                              not needed for the present goal

| Now | Then |
|---|---|
| `Native Linux Containers on Windows.md` | `docs/archive/original-design.md` |
| `docs/HANDOFF-archive.md`, `docs/research/A-…` to `E-F-…`, `session-12-reports.md`, `LTP-failures.txt` | `docs/archive/` |
| `docs/FASTER.md` | what still holds moves here, the rest to `docs/archive/` |
| `docs/research/REMAINING.md` | `docs/REMAINING.md` |
| `.harness/notes/agent-brief.md` | `docs/agent-brief.md`, rewritten after §3.4 |
| `.archify/`, `.harness/{sweep,ci-mem,ctr2}`, other notes | `docs/archive/` |
| `scripts/__pycache__/` | out of git |
| `tests/record`, `tests/sweep-*.tsv` | `tests/truth/images`, `tests/status.tsv` |

About 20 source files, scripts and workflows mention these paths and change in the same commit. Moves and changes of content never share a commit, so that history stays readable.

## 5. Order of work

No new images and no features until step 5 is done.

| Step | What | Done when | State |
|---|---|---|---|
| 0 | Merge the 11 commits of `claude/cool-ritchie-6u3351`. Everything below would conflict with them otherwise | one full level 2 run is green at that commit | **next**: on `claude/lucid-bell-7ehvpe`, not in `main`. Full run of `2c2e232`: all green but the gate step `s3-postgres`, whose fixed wait was wrong and is corrected (F168). Left: one full run (`HANDOFF.md` §9) |
| 1 | Move files (§4, without `engine-syscalls`), pin the Rust version, take generated files out of git | level 0 green, no old path left | open |
| 2 | Truth store and its check; fixtures first, then LTP | a push without a new key starts no Linux job | open |
| 3 | One workflow with one build; `affected.py`; status table; core set | each commit is built once; level 1 takes 10 min or less | open |
| 4 | Split `sys.rs` and `lib.rs` by area, without a change in behaviour | LTP, fixtures and guard images give the same results as before | open |
| 5 | Run the 22 images of the core set without a result from the present engine, at most 20 per run; look at the 3 that fail (`crac`, `stressipc`, `stressproc`) | each has a result from the present engine, each failure a cause card | open |
| 6 | Development goes on with 3 to 5 agents | | open |

What this does not solve: only Windows shows how the engine behaves, and we have it only on GitHub, minutes away. A Windows machine that a session can use
directly would shorten that wait more than anything else on this page.

## 6. Limits of this analysis

- Coverage counts kinds of system calls, options and outcomes. It does not see timing, data or the instruction rewriter, which caused the worst regression. The rewriter has its own check, `corpus.sh`.
- The recordings leave out calls such as `futex` on purpose, because their results depend on timing. For those, `affected.py` must answer "all images", not "none".
- "Behaviour that two or more images share" leaves out what a single image does. Such an image is still needed for that behaviour.
- The times of level 1 and 2 are estimates from the step times above, not measurements of the new workflow.

## 7. Sources

- Anthropic, *Building a C compiler with a team of parallel Claudes*: <https://www.anthropic.com/engineering/building-c-compiler>
- gVisor, rules for agents (behaviour of Linux is what tests show, own worktrees): <https://raw.githubusercontent.com/google/gvisor/HEAD/AGENTS.md>
- Facebook, *Predictive test selection*, on running a third of the tests (from the published summary): <https://engineering.fb.com/2018/11/21/developer-tools/predictive-test-selection/>
- matklad, *Large Rust Workspaces*, flat `crates/` folder (from a search summary, the page could not be opened here): <https://matklad.github.io/2021/08/22/large-rust-workspaces.html>
