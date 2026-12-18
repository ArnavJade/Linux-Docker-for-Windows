# winlinux — agent map

Run unmodified Linux x86-64 containers natively on Windows (no VM). Design:
`Native Linux Containers on Windows.md`. **Status, findings, toolchain traps
and next steps: `HANDOFF.md` (read first).**

Rules:
- Toolchain is `stable-x86_64-pc-windows-gnu` (no MSVC on this machine). Never
  add a dependency that uses raw-dylib or C code; see HANDOFF.md §3.
- Gate: `powershell -NoProfile -File scripts/init.ps1` must print `ALL GREEN`
  (`-Stage N` adds the real-image exit gate for stage N).
- Linux fixtures: `tests/fixtures/*.rs` -> `scripts/build-fixtures.ps1`.
- Unsafe code: confine to small modules, `// SAFETY:` comment on each block.
- Long logs go to `.harness/logs/`, never into the conversation.
- Bash tool: prefix `MSYS_NO_PATHCONV=1` when passing Linux paths to winlinux.exe.
- After each ticket: commit, update HANDOFF.md and `.harness/feature_list.json`.
