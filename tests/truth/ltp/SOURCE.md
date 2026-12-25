# LTP on real Linux

What LTP's system call tests do in Docker on GitHub's Linux runner: `results.txt` (1506 tests: 967 PASS, 383 FAIL, 155 SKIP, 1 HANG) and `log/`, the output of those
that did not pass. `key` holds the hash of what decides the results, and the name of the cache on GitHub with the image of the programs behind them (240 MB, not in git).
`python3 scripts/ci/truth.py check ltp` compares; the workflow `linux-reference` records them again when the key is another one.

The first set was taken from the artifact `reference` (id 17821860127) of the workflow `conformance` at `107251f`, 2026-12-25; that workflow kept it in a cache, so the run may be older.
