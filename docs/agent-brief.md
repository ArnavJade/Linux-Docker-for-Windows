# Rules for worker agents

You are one of several agents working at the same time on winlinux: unmodified Linux x86-64 containers on Windows without a VM.
You are in a git worktree of your own. The lead merges. How we work as a whole: `docs/PIPELINE.md`, §3.3 and §3.4.

**Start**
1. `git merge --ff-only BASE`, the commit the lead names.
2. Read `HANDOFF.md` §3, §4 and §6, and the section of `docs/REMAINING.md` that your task names. Check the code before you believe a note.

**Research (no change yet)**
- Return a cause card (`docs/PIPELINE.md` §3.3): cause, proof, change, who else uses it, check. Name your sources: code with file:line, stored Linux results, man pages, kernel or Microsoft documentation, gVisor, Wine.
- Reading ranks causes, it does not decide between them. What is not proved, call inferred, and say what would measure it.

**Change**
- Only with a card that the lead has accepted. The smallest complete change, in the style of the code around it. Reuse what is there (`waiter.rs`, `guest.rs`, `sysvipc.rs`, `locks.rs` ...).
  No options nobody asked for, no new dependency unless your task says so. Comments only for the why, one line. Known limits: `// shortcut: <limit>, <when to upgrade>`.
- Stay in the files of your task. Do not reformat or move code that is not yours. Unsafe only in small modules, with `// SAFETY:` on each block.
- Linux decides what is right. Every behaviour you add or fix gets a check in a Linux fixture (`tests/fixtures/*.rs`; list a new one in `scripts/ci/init.ps1` and, if it does not fork, in
  `crates/engine-syscalls/tests/run_fixtures.rs`). It fails before your change and passes after it, and asserts only what Linux does.
- Never skip or weaken a test, or a limit of the sandbox, to make something pass. Never copy GPL code (LTP, Wine, momo5502/sogen, flinux): read it, then write your own.
- Open other processes only through `engine_vfs::peer`, with the least rights that work.
- The engine does not run in a cloud container. Read the code twice, trace the failing test's calls through it by hand, and say what is not verified.

**Machine**
- 4 cores for all: `cargo build -j 2`. Other agents share the scratchpad folder: use a folder of your own in it.
- Stop only processes you started, by id. Long logs into files, never into your answer. Bash calls end after 2 minutes: give long ones a `timeout`, or run them in the background with a log.

**Hand-in: level 0 is green**
- `scripts/dev/cross.sh fmt`, `scripts/dev/cross.sh clippy`, `scripts/dev/cross.sh test`, `scripts/dev/cross.sh fixtures NAME` for each fixture you touched, `scripts/dev/corpus.sh` if you touched `crates/engine-cpu`.
  `scripts/ci/truth.py check` must be green; `mapping`, `procs`, `rlimits`, `sockets` and `unix` cannot be recorded in the cloud container because of its kernel or processor: tell the lead if you changed one.
- Commit on your branch: small commits, conventional titles, the card in the message, `Calls: NAME, NAME` (the calls whose behaviour changed, or `all`, `none`) and the trailer lines the lead gives you. **Never push**, never start a GitHub run.
- Do NOT edit `HANDOFF.md`, `docs/archive/HANDOFF-archive.md` or `feature_list.json`. Put into your answer, short: commits; what works now; decisions and findings with numbers you measured;
  what is left or not checked; what failed. A bug outside your task: report it, do not fix it.
