# winlinux — agent map

Run unmodified Linux x86-64 containers natively on Windows (no VM).
**Read `HANDOFF.md` first** (state, traps, what remains), then `docs/PIPELINE.md`: how we work and
in which order (its §5 names the next step). Where an older document disagrees with it, the pipeline wins. For the task you
pick, read its section in `docs/REMAINING.md`; the code's map is `docs/ARCHITECTURE.md`. Look up only, never read whole:
`docs/archive/HANDOFF-archive.md` (every D##/F## number, history) and the original design
`docs/archive/original-design.md` (881 KB).

Rules:
- Toolchain is `x86_64-pc-windows-gnu`, its version pinned in `rust-toolchain.toml` (no MSVC). Never
  add a dependency that uses raw-dylib or C code; see HANDOFF.md §3.
- Tests go by level (`docs/PIPELINE.md` §3.1). On Linux: `scripts/dev/cross.sh clippy`, `test`, `fixtures NAME`. On
  Windows: `powershell -NoProfile -File scripts/ci/init.ps1` must print `ALL GREEN` (`-Stage N` adds the real images of stage N).
- No fix without a cause card (`docs/PIPELINE.md` §3.3), and a `Calls:` line in each commit that touches the engine.
- Linux fixtures: `tests/fixtures/*.rs` -> `scripts/dev/build-fixtures.ps1`.
- Unsafe code: confine to small modules, `// SAFETY:` comment on each block.
- Long logs go to `.harness/logs/`, never into the conversation.
- Bash tool: prefix `MSYS_NO_PATHCONV=1` when passing Linux paths to winlinux.exe.
- After each ticket: commit, update HANDOFF.md in place (keep it short; decisions, findings
  and the log go to the end of the archive) and `.harness/feature_list.json`.
