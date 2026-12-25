# S5-01 / S5-02 (non-TTY): winlinux-dockerd — Docker Engine API daemon

`crates/docker-api` -> `winlinux-dockerd.exe`. Hand-written HTTP/1.1 on std threads
(one thread per connection), `serde_json` only; no tokio/hyper. Each container is one
`winlinux.exe run --keep --cid <12 hex> ...` child with piped stdio.

## Run it
```
target\release\winlinux-dockerd.exe                       # tcp://127.0.0.1:2375 + \\.\pipe\winlinux_engine
winlinux-dockerd.exe --host tcp://127.0.0.1:PORT --pipe NAME|"" --state-dir DIR
```
`--pipe ""` disables the pipe. `WINLINUX_EXE` overrides the `winlinux.exe` next to the daemon.
First line on stdout: `listening tcp://ADDR` (tests use port 0). State (default
`%LOCALAPPDATA%\winlinux\dockerd\containers\<id64>\{config.json,<id>-json.log}`) is reloaded
at start; a run that was live when the previous daemon died becomes `exited (255)`.

With a real docker CLI (none on this machine — untested with the real client; see Risks):
```
docker -H tcp://127.0.0.1:2375 run --rm alpine:3.20 echo hi
docker -H tcp://127.0.0.1:2375 run -d --name s alpine:3.20 sleep 100; docker -H ... ps; docker -H ... stop s
docker -H tcp://127.0.0.1:2375 run -i --rm alpine:3.20 cat
docker -H npipe:////./pipe/winlinux_engine ps -a
```
Verified by hand: `curl.exe` on TCP and a PowerShell `NamedPipeClientStream` on the pipe.

## Endpoints (optional `/vN.NN` prefix everywhere)
| Endpoint | Status |
|---|---|
| GET/HEAD `/_ping`, GET `/version`, `/info` | done (ApiVersion 1.45, Min 1.24, linux/amd64, KernelVersion 6.6.0-winlinux, Driver winlinux-overlay) |
| GET `/events` | held open, emits nothing |
| GET `/images/json`, GET `/images/{name}/json` | done (Id = manifest digest; Size 0) |
| POST `/images/create?fromImage&tag` | done: JSON progress lines from `registry::pull`; errors as `{"error":..}` line |
| DELETE `/images/{name}` | 501 |
| POST `/containers/create?name=` | done (404 `No such image: X`, 409 name conflict, 400 no command) |
| POST `/containers/{id}/start` | 204 / 304 already running |
| POST `/containers/{id}/wait?condition=` | next-exit, not-running, removed; headers flushed first (moby does too) |
| GET `/containers/json?all=` | done (no `filters`) |
| GET `/containers/{id}/json` | done |
| GET `/containers/{id}/logs` | stdout/stderr/follow/tail/timestamps, 8-byte framing (raw when Tty) |
| POST `/containers/{id}/attach` | 101 hijack (exact docker bytes) or 200 raw stream; stdin forwarded; client half-close closes the container's stdin; `logs=1` replays |
| POST `/containers/{id}/kill?signal=`, `/stop?t=&signal=`, `/restart` | done (see signals) |
| DELETE `/containers/{id}?force=` | done (409 if running without force) |
| POST `/containers/{id}/resize` | accepted, no-op |
| POST `/containers/prune` | done (removes all not-running) |
| `/exec` family | 501 |
| everything else | 404 `page not found` (no networks/volumes/stats/top/rename/pause/build) |

## Design decisions
- Container id = 64 hex (sha256 of time/pid/counter); the guest hostname and the store
  dir are its first 12 hex. Added hidden flag `winlinux run --cid ID` for this.
- `winlinux run` is always invoked with `--keep` (the daemon owns lifetime; `docker start`
  of an exited container reuses its writable layer) and `--entrypoint ""` + the full
  argv: the daemon merges image Entrypoint/Cmd/Env/WorkingDir/User at create time
  (docker semantics: an Entrypoint override without Cmd drops the image Cmd), so
  inspect shows the effective config.
- Removal deletes both the daemon dir and `store.container_dir(cid12)` (retries ~5 s while
  `owner.lock` is released). AutoRemove is done by the waiter thread after the run exits.
- Output: two pump threads per run write the json-file log and broadcast to subscribers
  under one mutex (`Out`), so snapshot-then-follow has no gap/duplicate. `closed` flag
  makes a late subscriber not wait forever.
- Streaming responses are close-delimited (`Connection: close`, no chunking); all others
  have Content-Length and keep-alive.
- Named pipe: **overlapped** server handle (`PipeConn`, Arc-shared across threads). A
  synchronous pipe handle serialises a blocked ReadFile against WriteFile from another
  thread, which would deadlock attach (stdin reader vs output writer). First instance is
  created with FILE_FLAG_FIRST_PIPE_INSTANCE (no squatting), `PIPE_REJECT_REMOTE_CLIENTS`.
- Signals: new `engine_syscalls::sigbox::post(host, pid, sig, from, code)` (the old
  `send_code` now calls it) posts to the container init's mailbox
  `Local\winlinux-sig-{cid12}-1` from outside the guest. SIGKILL = TerminateProcess(137) on
  the `winlinux run` process (its kill-on-close job takes the guest processes along).
  `stop` = SIGTERM, wait `t` (default 10 s), then kill. Note Linux pid-1 semantics apply:
  an init without a SIGTERM handler ignores it, so `docker stop` of `sleep 100` takes `t`
  seconds — same as real docker.

## Shortcuts (`shortcut:` limits)
- TTY (`-t`): Tty=true streams raw bytes from the same pipes (no PTY, no resize); `-t` only
  sets TERM. Upgrade when the software /dev/ptmx lands.
- Whole json log read into memory on replay; `tail` counts lines approximately for partial lines.
- Log chunks are raw read chunks (not split at newlines like docker); non-UTF-8 output is lossy in the log file.
- Chunked request bodies are decoded; `Expect: 100-continue` is not handled (docker clients do not send it).
- Daemon listens on loopback / default pipe ACL: any local process can drive it. No auth.
- Image Size is 0, no `filters=` anywhere, no StopSignal/StopTimeout from the image config.
- The daemon and containers must share a Windows session (`Local\` named objects).
- Images identified by name only (no `sha256:` id lookup, DELETE 501).
- exec: `winlinux exec` is not built. It cannot simply open the running container's
  overlay: `upper.redb` is opened exclusively by the run process (redb file lock), so an
  exec needs either a request channel into the running init or a shared-upper design.

## Findings
- `docker run` flow needs: create (404 -> pull -> retry), attach(hijack) **before** start, wait
  (next-exit / removed) before start. All handled; wait counts completed runs so it can be armed early.
- moby flushes 200 headers before blocking in `/wait`; the Go client's wait goroutine relies on it.
- `Command::spawn` of `winlinux run` with piped stdin: dropping the `ChildStdin` is EOF for the guest (OpenStdin=false).

## Left
TTY/PTY attach + resize, port publishing (`-p`; containers use the host network), user networks / compose DNS,
exec, image removal/tag/build/save/load, stats/top/pause/rename, `filters`, events, real-docker-CLI verification.

## Risks
Never run against a real `docker.exe` (not installed here). Wire format follows moby's API 1.45
source from memory; the first real CLI run may expose a missing field in inspect/info.
