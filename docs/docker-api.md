# S5: winlinux-dockerd — Docker Engine API daemon

`crates/docker-api` -> `winlinux-dockerd.exe`. Hand-written HTTP/1.1 on std threads (one thread
per connection), `serde_json` only; no tokio/hyper. Each container is one
`winlinux.exe run --keep --cid <12 hex> ...` child with piped stdio; each exec is one
`winlinux.exe exec ...` child.

## Run it
```
target\release\winlinux-dockerd.exe                       # \\.\pipe\winlinux_engine only
winlinux-dockerd.exe --host tcp://127.0.0.1:PORT --pipe NAME|"" --state-dir DIR
```
On Windows: `docker -H npipe:////./pipe/winlinux_engine ps`. TCP only with `--host` (since session
10): the API has no login, containers reach the host's loopback, and `-v C:\:/x` through the API
is a way out of the sandbox. Containers cannot open the pipe (test `supervise::tests::confined`).
`--pipe ""` disables the pipe. `WINLINUX_EXE` overrides the `winlinux.exe` next to the daemon.
First stdout line: `listening tcp://ADDR` (tests use port 0) or `listening npipe:////./pipe/NAME`. State lives in `--state-dir`
(default `%LOCALAPPDATA%\winlinux\dockerd`): `containers/<id64>/{config.json,<id>-json.log}` and
`networks.json`; named volumes in `<store>/volumes/<name>/{meta.json,_data}`. A run that was live
when the previous daemon died becomes `exited (255)`.

## Verified with the real docker CLI (docker:cli 29.x, API 1.45) — no docker.exe on this machine
The Linux CLI runs inside winlinux; plain `winlinux run` uses the host network, so `127.0.0.1` reaches the daemon:
```
winlinux pull docker:cli
winlinux run -e DOCKER_HOST=tcp://127.0.0.1:PORT docker:cli docker ps
winlinux run -t ... docker run -it ...     # -t = guest pty for the CLI container (piped stdio)
winlinux run -v D:\dir:/work -w /work -e DOCKER_HOST=... docker:cli docker compose up -d
```
Use a private `WINLINUX_ROOT` for the daemon when you test `rmi`/`prune`: the default store is
shared with every other worktree. The gate (`scripts/ci/init.ps1 -Stage 5`, steps `s5-cli-*`) runs
version, run, exec (+exit code), ps filters, top, cp, volume/network, events and compose up/exec/down.

PASS (manually, real CLI): version, info, pull, images, run (fg, -d, -i piped stdin, --rm, --name, -e,
-w, -u, -v bind/volume, -l, -p, --network, --hostname, --add-host, -t with -it), ps [-a] [--filter name/label/network/status],
logs [-f] [--tail], exec [-i] [-t] [-e] [-w] with exit codes, attach, stop/start/restart/kill/wait/pause/
unpause, inspect [-f], top, stats [--no-stream], rename, cp (both directions, running and stopped),
rm [-f], tag, history, rmi, network create/ls/inspect/rm/connect, volume create/ls/rm, events
(live and --since/--until/--filter), system df, health checks, --restart, --memory/--cpus/--pids-limit,
`docker compose up -d / ps / logs / exec / down -v` and `up --abort-on-container-exit`.

## Endpoints (optional `/vN.NN` prefix everywhere)
| Group | Endpoints |
|---|---|
| system | `_ping`, `auth`, `version`, `info`, `events` (history ring of 2000, since/until/filters type, event, container, image, label, network, volume), `system/df` |
| images | `json` (+filters reference/label/dangling/before/since, one entry per image with all tags), `create` (pull), `{name}/json`, `{name}/history`, `{name}/tag`, DELETE (untag; 409 when a container uses it; removes record + layer DBs no other image uses). Lookup by tag, `sha256:` id or short id |
| containers | `create` (name validation, image labels/StopSignal/Healthcheck merged), `json` (+filters label, name, id, status, ancestor, network, exited, health, volume, before, since; limit), `prune`, `{id}/json|start|stop|restart|kill|wait|logs|attach|resize|pause|unpause|rename|update|top|stats|archive|exec`, DELETE |
| exec | `containers/{id}/exec`, `exec/{id}/start` (101 hijack, plain 200 stream, Detach; tty raw / non-tty framed), `exec/{id}/json`, `exec/{id}/resize` |
| networks | `networks` (+filters), `create`, `{id}` (name, id or prefix), DELETE, `connect`, `disconnect`, `prune`; default bridge/host/none |
| volumes | `volumes` (+filters), `create`, `{name}`, DELETE (409 in use), `prune` (anonymous only unless `all=true`) |

## Design decisions
- Container id = 64 hex (sha256 of time/pid/counter); the guest hostname and store dir are its first
  12 hex (hidden flag `winlinux run --cid`). `run` is always `--keep` + `--entrypoint ""` + the merged argv.
- TTY: `Tty` containers/execs run with `winlinux run|exec -t` over pipes: the stdout pipe carries the raw
  terminal bytes (no framing), stdin is the raw input. A tty container keeps its stdin pipe open even
  without `OpenStdin` (EOF would hang up the pty). Resize = `engine_syscalls::pty::resize(cid12, relay
  winpid, rows, cols)`, retried for 5 s because the pty appears a moment after start; `ConsoleSize` and the
  last `resize` are applied at start.
- exec waits (<= 10 s) for the container's `run.json` before spawning, so `exec` right after `start` works.
- Output: two pump threads per run write the json-file log and broadcast to subscribers under one mutex.
  Streaming responses are close-delimited; all others have Content-Length and keep-alive.
- Named pipe: overlapped server handle (a synchronous one serialises ReadFile against WriteFile and would
  deadlock attach).
- Signals: `engine_syscalls::sigbox::post`; SIGKILL = TerminateProcess(137) of the `winlinux run` process.
  `stop` = StopSignal (query, config, SIGTERM) then SIGKILL after t (query, StopTimeout, 10 s); it sets
  `manual_stop` so restart policies do not fire. Linux pid-1 rules apply (init without handler ignores TERM).
- Restart policy: no / on-failure[:n] / always / unless-stopped, docker's 100 ms doubling back-off, in the
  run's waiter thread. `update` can change the policy.
- Healthcheck (`Healthcheck` from create or image): probe = `winlinux exec` per interval; `State.Health`
  with starting/healthy/unhealthy, last 5 log entries, `health_status` events, `(healthy)` in `ps`.
- Networks: per-container endpoint (IP, MAC, aliases, gateway) in `State.nets` (persisted), IPAM
  172.17.0.0/16 for bridge, 172.18-31.0.0/16 (not 172.30) for user networks, lowest free host address.
  `Daemon::join_networks` (netvol.rs) turns the endpoints into `winlinux run` flags at every start:
  `--network bridge --ip`, `-p`, `--add-host`, `--dns`, `--hostname`; `host`, `none` and `container:X` too.
  The caller holds the container's `st` lock, so it gets the endpoints as an argument.
- Addresses are reserved at start (`bridge::reserve`, a named mutex): when another daemon or a
  `winlinux run --ip` has the address, the endpoints move to a free one; a fixed address is an error.
- Published ports: the daemon picks ephemeral host ports and test-binds every port before the start, so a
  taken port is docker's "port is already allocated" error. The live ones are in `State.ports`.
- DNS: a container on a user-defined network gets `nameserver 127.0.0.11`, served by the daemon (`dns.rs`)
  on 127.(B+128).C.D:53 while the container runs: name, alias, short id and NAME.NETWORK of running
  containers on a shared network; everything else goes to `HostConfig.Dns` or the host's DNS servers.
- The daemon runs in a kill-on-close job: containers stop with it, even if it is killed (no live-restore).
- After a daemon start, `always`, `unless-stopped` and `on-failure` containers are started again (docker's rules).
- A failed start counts as a run with exit code 128, so that waiting clients finish; `--rm` removes it.
- Volumes: `Binds`, `Mounts` and the image's `Volumes` -> `-v <host>:<guest>[:ro]`; a source that is a volume
  name maps to `<store>/volumes/<name>/_data`. That directory is a small Linux filesystem (`upper.redb` +
  `upper/`, `engine_vfs::create_volume`, `Overlay::add_volume`): owners, modes, symlinks, sockets and
  case-sensitive names work, which host binds (`-v C:\\dir:/x`) do not offer. A new volume is seeded with the
  image's files at its mount point at the first start. Volumes from older versions that hold files stay plain
  directories. Anonymous volumes are named sha256(container id + target); `rm -v` and `--rm` delete them.
- tmpfs (`--tmpfs`, `Mounts` type tmpfs): the same kind of filesystem in `containers/<cid>/tmpfs/<n>`, made
  anew at every start.
- HostConfig.Memory / NanoCpus (or CpuQuota/CpuPeriod) / PidsLimit -> `--memory/--cpus/--pids-limit`.
  A process killed for lack of memory adds a byte to `containers/<cid>/oom` (`cgroup::OOM_FILE`): that is
  `memory.events`' `oom_kill`, and the daemon looks every 500 ms and at the end: `State.OOMKilled`, event `oom`.
  A Windows allocation that fails in the engine itself (not the guest's memory) is not counted.
- HostConfig.CapAdd / CapDrop / Privileged -> the same flags.
- HostConfig.SecurityOpt (moby's parseSecurityOpt; anything else is a 400 at create): `seccomp=unconfined|builtin` is
  passed on; a custom profile (the CLI sends the file's text) is checked and written to `seccomp.json` for
  `winlinux run --security-opt seccomp=FILE` (`seccomp_profile.rs`: moby's format, a table by syscall number, applied
  instead of the default profile, to privileged containers too). Unlike moby, unknown keys are refused. `label=` and
  `apparmor=` are ignored. `no-new-privileges` is passed on (no set-user-ID, `NoNewPrivs: 1`, inherited by exec).
- Exec `Privileged` -> `winlinux exec --privileged`: every capability; the container's seccomp profile stays (as
  moby). A non-root exec user has no effective capabilities after execve, only the bounding set. `Seccomp:` in
  /proc/PID/status and PR_GET_SECCOMP are 2 under any profile; `Seccomp_filters:` is not a count of the program's own.
- HostConfig.ShmSize -> `winlinux run --shm-size`, only when given: /dev/shm is then a size-limited tmpfs volume
  (ENOSPC, `df`), which starts a container 25-60 ms later and creates small files there about 5 times slower.
  Without it /dev/shm is a directory of the writable layer with no 64 MB limit (inspect still says 64 MB).
- Build (`build.rs`, `dockerfile.rs`): `docker build`, `docker compose build` and buildx with its docker driver work without
  settings. `buildkit.rs` speaks BuildKit's protocol (gRPC over `POST /grpc` and `POST /session`, D140) and lets the
  same builder do the work as the classic API (`POST /build`, `DOCKER_BUILDKIT=0`). All instructions, multi-stage, `--target`, build args, ONBUILD, `ADD` of tar files. The
  context is unpacked into a throw-away layer; `COPY` makes a layer directly from it or from another stage
  (`engine_vfs::pack::copy_layer`); `RUN` is an ordinary container whose writable layer is committed
  (`pack::commit_container`). Cache: `<store>/buildcache/<key>` -> layer and date; the key chains the step
  before, the instruction, the build args and a hash of the copied files. `builder prune` empties it.
- save/load/commit (`pack.rs`): `docker save` layout (manifest.json + blobs), plain, gzip or zstd on load. Layers are
  packed anew, so a saved image has another id than the registry's; loading it moves the name to that id.
- push (`images::push`, `Client::push` in `registry.rs`): every layer the registry does not have yet, then config and manifest;
  credentials from `X-Registry-Auth`. export/diff read the container's writable layer (`pack::export_container`, `pack::changes`).
- Images are pinned: a container refers to its image by the record `<none>@<id>`, never by a tag, because every
  fork re-opens the image and a rebuild or pull may move the tag meanwhile. An image that loses its last tag
  stays as an untagged one; `image prune` deletes those no container uses.
  `rmi` frees little disk space by itself: file contents go with `image prune`,
  `builder prune` or `winlinux prune`, and only while no container runs.
- docker cp: GET/PUT/HEAD `archive` need nothing in the image. The hidden `winlinux exec|run --archive
  stat|get|put PATH` is the engine inside the container's sandbox (`engine-vfs/src/archive.rs`): it sees volumes and
  binds, follows symlinks only within the container, and streams (`get`: a JSON stat line, then the tar; `put`: a
  tar, also gzip/zstd, on stdin). A running container is joined, a stopped one is run on its own layer.
- stats: CPU time / working set summed over the container's host processes (`proctab::peek` ->
  GetProcessTimes/GetProcessMemoryInfo); system CPU from GetSystemTimes; network/blkio are zeros.

## Shortcuts (`shortcut:` limits)
- A container has one address, repeated on all its networks.
- Networks are isolated by the engine of the container that connects or sends: "no route to host" at once,
  where Docker lets the caller wait. This keeps honest programs apart, not hostile ones. A change by
  `network connect`/`disconnect` counts after at most a second; open connections stay.
- `--internal` networks have no way out, only to the gateway (the Windows host), but their DNS server still
  forwards names to the outside.
- A subnet outside 172.17-31.x.x (compose `ipam`) is replaced by an automatic one; a fixed IPv4 address keeps
  its host part. The gateway is always 172.B.0.1.
- A port is free for a moment between the daemon's test bind and the container's proxy binding it.
- pause freezes the container's job object (`engine_vfs::job`, `JobObjectFreezeInformation`): no process runs, sees
  no signal, and `kill`, `stop` and `rm -f` work as in Docker. The daemon holds the gates of the container's layers
  meanwhile; a process frozen inside one of the engine's other shared mutexes (held for a few instructions; `bridge`,
  port table, sockets on a volume) delays whoever needs it until `unpause`. `commit` does not pause.
- The builder is not BuildKit: steps run one after the other, also of stages nobody needs; no `-o`/`--output` other than an image, no
  cache import and export, attestations, `--build-context`, `--check`/`--call`, no platform but linux/amd64 (an error each,
  except cache and attestations, which are ignored, as are `--shm-size` and `--ulimit`). `# syntax=` is ignored. `RUN --mount`: writes into
  a bind mount end up in the layer (BuildKit drops them), a secret's mount point stays as an empty file, ssh is
  missing. A URL in `ADD` is loaded again by every build. Errors: `RUN --security`, `ADD` of git or of xz/bzip2 archives,
  `COPY --exclude/--parents`.
- `docker load` needs docker's manifest.json (no plain OCI layouts). `docker import` reads plain, gzip and zstd tars.
- Image id is the manifest digest for pulled images, the config digest (as in docker) for built ones. Blobs of deleted layers stay on disk.
  Untagging a tag a container was created from is refused (409), stricter than docker.
- tmpfs is on disk; `size=` is a limit (ENOSPC). `StorageOpt: {size}` works,
  other storage options are ignored. `:nocopy` and volume `driver_opts` are ignored.
- Volume contents are not readable as files on Windows; use `docker cp`.
- `top` has fixed `ps -ef` columns (ps_args ignored) and shows the arguments of a program, not a title that it gave itself later; stats one-shot sleeps 250 ms between two samples.
- docker cp: no `copyUIDGID` (files keep the archive's uid/gid). A paused container is read and written by a helper
  outside its frozen job, which the broker refuses: its bind mounts fail (500). `--storage-opt` is checked per file.
- json-file log (`logfile.rs`): one entry per line, `max-size` / `max-file` rotation, replay reads line by line.
  `compress` is accepted and does nothing; other log drivers are written as json-file. A line that arrived in two
  reads is two entries; non-UTF-8 output is lossy. `logs --since/--until` are ignored.
- Chunked request bodies are decoded; `Expect: 100-continue` is not handled.
- Default pipe ACL: any program of the user can drive the daemon, with `--host` any local program and container. No auth. No swarm,
  plugins or secrets.
- Daemon and containers must share a Windows session (`Local\` named objects).

## Findings
- `docker run` needs: create (404 -> pull -> retry), attach (hijack) **before** start, wait before start.
- The CLI sends `EndpointsConfig: {"default": ...}` and `NetworkMode: "default"`: both mean `bridge`.
- Error codes matter: a 404 from create makes the CLI try to pull, so every non-image error in `create`
  must not be 404 (it was `network default not found`).
- moby flushes 200 headers before blocking in `/wait`; the Go client relies on it.
- compose needs network/volume create+inspect with labels and `filters=label`, `GET /containers/json` with
  label filters, image inspect by tag and the events stream; all in place.

## Engine issues seen (not fixed here; outside this crate)
- `stty size` on a fresh pty (never resized): `0 0` with GNU stty. BusyBox prints "stty: standard input":
  it treats 0 rows as an error itself, the ioctl succeeds (checked in session 10, not an engine bug).
