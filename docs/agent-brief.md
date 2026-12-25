# Common rules for worker agents (session 14)

You are one of several agents working at the same time on winlinux: unmodified Linux x86-64 containers on
Windows without a VM. You are in your own git worktree. The lead merges your branch.

**Start**
1. `git merge --ff-only s14` (if that fails: `git reset --hard s14`; your worktree is new and holds nothing).
2. Read `HANDOFF.md` §3 to §6 (environment, rules, map, debugging). Read the section of
   `docs/REMAINING.md` and of the notes that your task names. Check the code before you believe a note.
3. Build in your worktree: `cargo build --release -p cli-runner`. Your exe is `target/release/winlinux.exe` in the
   worktree. Fixtures: `powershell -NoProfile -File scripts/dev/build-fixtures.ps1`.

**Work**
- Smallest complete change, in the style of the code around it. Reuse what is there (`waiter.rs`, `guest.rs`,
  `sysvipc.rs`, `locks.rs` ...). No options nobody asked for, no new dependency unless your task says so.
  Comments only for the why, one line. Known limits: `// shortcut: <limit>, <when to upgrade>`.
- Put your code in your own module or function; keep edits to shared dispatch code (`sys.rs`) short, others edit
  it too. Do not reformat or move code that is not yours.
- Unsafe only in small modules, with `// SAFETY:` on each block.
- Linux is the reference. Man pages and the LTP/gVisor test sources tell you what a test expects: use the web-fetch agent
  or WebFetch if you have it for `https://raw.githubusercontent.com/linux-test-project/ltp/master/testcases/kernel/syscalls/NAME/NAMEnn.c`.
  Never copy GPL code into this repository: write your own test.
- Every behaviour you add or fix gets a check in a Linux fixture (`tests/fixtures/*.rs`: extend one or add one, then
  also list it in `crates/engine-syscalls/tests/run_fixtures.rs`). Fixtures also run on real Linux in CI (Docker, root, no
  extra capabilities, seccomp unconfined), so assert only what real Linux does.
- Do not weaken a test or a limit of the sandbox to make something pass.

**Machine**: 8 cores and 25 GB of commit are shared by all agents.
- Build with `cargo build -j 3`. Do not run `scripts/ci/init.ps1 -Stage N`, `scripts/ci/sweep.sh`, `winlinux prune` or `rmi`,
  and do not delete anything in `%LOCALAPPDATA%\winlinux`: the lead runs the full gate. `alpine:3.20`,
  `debian:bookworm-slim` and the images of the gate are already pulled. Do not download other things to this machine.
- Stop only processes you started, by id (`Stop-Process -Id`). Never kill by name: other agents run winlinux.exe too.
- Bash calls end after 2 minutes: give long ones a `timeout` parameter, or run them in the background with a log.
- Tests that measure time can fail under load: run again alone before you hunt them.
- Long logs into files (`.harness/logs/` or `.harness/tmp/` of your worktree), never into your answer.
- Do not push, except when your task says so.

**Finish**
- Must pass: `cargo fmt --all`, `cargo clippy --workspace --all-targets -j 3 -- -D warnings`, and
  `cargo test -p <crates you changed>` (for engine-syscalls that runs only the five fixtures that do not fork; run the others with winlinux.exe). For fixes of races:
  `scripts/debug/stress.sh 40 NAME`.
- Commit on your branch (small commits, conventional titles), last line of the message:
  `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`
- Do NOT edit `HANDOFF.md`, `docs/archive/HANDOFF-archive.md` or `feature_list.json`. Put into your final answer, short:
  branch and commits; what works now; design decisions and findings the next developer must know (with numbers you measured);
  what is left or not checked; which LTP tests should pass now. Say plainly what failed.
- If you find a bug outside your task, report it, do not fix it.

# Without a Windows machine (session 15 on)

The user's Windows machine is not available: its virus scanner removed the checkout. Work on Linux instead:
`scripts/dev/cross.sh build | clippy | test | fixtures [NAME]`. What that cannot show (running the engine) is checked in batches by GitHub
Actions, which the lead starts: **agents never push**. Rules on top of those above:
- `scripts/dev/cross.sh clippy` and `scripts/dev/cross.sh test` must pass; run every fixture you touch with `scripts/dev/cross.sh fixtures NAME`.
  `procs`, `rlimits`, `sockets`, `unix` fail in the cloud container for reasons of its kernel and pass in CI.
- You cannot run the engine: read the code twice, trace the failing test's calls through it by hand, and say in your answer what is not verified.
- Open other processes only through `engine_vfs::peer` with the least rights that work.
