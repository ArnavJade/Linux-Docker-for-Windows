# winlinux — agent map

Run unmodified Linux x86-64 containers natively on Windows (no VM).
**Read `HANDOFF.md` first** (state, traps, what remains, next steps). For the task you
pick, read its section in `docs/research/REMAINING.md`. Look up only, never read whole:
`docs/HANDOFF-archive.md` (every D##/F## number, history) and the original design
`Native Linux Containers on Windows.md` (881 KB).

Rules:
- Toolchain is `stable-x86_64-pc-windows-gnu` (no MSVC on this machine). Never
  add a dependency that uses raw-dylib or C code; see HANDOFF.md §3.
- Gate: `powershell -NoProfile -File scripts/init.ps1` must print `ALL GREEN`
  (`-Stage N` adds the real-image exit gate for stage N).
- Linux fixtures: `tests/fixtures/*.rs` -> `scripts/build-fixtures.ps1`.
- Unsafe code: confine to small modules, `// SAFETY:` comment on each block.
- Long logs go to `.harness/logs/`, never into the conversation.
- Bash tool: prefix `MSYS_NO_PATHCONV=1` when passing Linux paths to winlinux.exe.
- After each ticket: commit, update HANDOFF.md in place (keep it short; decisions, findings
  and the log go to the end of the archive) and `.harness/feature_list.json`.
