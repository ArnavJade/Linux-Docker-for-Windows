# LTP on real Linux

What LTP's system call tests do in Docker on GitHub's Linux runner. Do not run them there again while both hashes match.

| | |
|---|---|
| Taken from | artifact `reference` (id 17821860127) of the workflow `conformance` at `107251f`, 2026-12-25; the workflow itself keeps it in a cache, so the run may be older |
| sha256 of `tests/conformance/ltp.Dockerfile` | `e30e0c706899df36a2941d8e8812bff2598bc483da758adbb23a831a6752ba7f` |
| sha256 of `scripts/ci/conformance.sh` | `2caf0278743d33b307265f3d583ae7a0b98e6fa333f14fdada3f48502ff0fe44` |
| Results | 1506 tests: 967 PASS, 383 FAIL, 155 SKIP, 1 HANG |

`results.txt`: test and result. `log/`: output of the tests that did not pass. Not here: the image with the programs (240 MB).
