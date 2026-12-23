# S5: containerd runtime shim and snapshotter

`crates/containerd-shim` makes containerd 2.x for Windows, unmodified, run Linux containers with winlinux:

| Program | containerd's name for it | What it does |
|---|---|---|
| `containerd-shim-winlinux-v1.exe` | runtime `io.containerd.winlinux.v1` | started by containerd, one per container; runs `winlinux run` and `winlinux exec` |
| `winlinux-snapshotter.exe` | proxy plugins `snapshot` and `diff` | started by you, one per containerd; keeps the image layers and the containers' files |

## Install

1. `cargo build --release -p cli-runner -p containerd-shim`. Put `winlinux.exe`, `containerd-shim-winlinux-v1.exe`
   and `winlinux-snapshotter.exe` from `target\release` into one folder, and that folder into the `PATH` of containerd (or
   use the folder of `containerd.exe`). `WINLINUX_EXE` names another `winlinux.exe`.
2. Add to `C:\Program Files\containerd\config.toml`:
   ```toml
   version = 3
   [proxy_plugins.winlinux]
     type = 'snapshot'
     address = '\\.\pipe\winlinux@snapshotter'
   [proxy_plugins.winlinux-diff]
     type = 'diff'
     address = '\\.\pipe\winlinux@snapshotter'
   [plugins.'io.containerd.service.v1.diff-service']
     default = ['winlinux-diff', 'windows', 'windows-lcow']
   # for `ctr images pull` without --local
   [[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
     platform = 'linux/amd64'
     snapshotter = 'winlinux'
     differ = 'winlinux-diff'
   ```
   A list of `unpack_config` replaces containerd's own: add an entry for `windows/amd64` (snapshotter and
   differ `windows`) if you pull Windows images too.
3. Start `winlinux-snapshotter.exe`, then containerd, as the same user or both as a service:
   ```
   winlinux-snapshotter [--address \\.\pipe\winlinux@snapshotter] [--root DIR] [--content DIR]
   ```
   Another pipe name needs an `@` too: Go's gRPC sends the name percent-encoded as `:authority`, which the crate `h2`
   refuses otherwise (PROTOCOL_ERROR).
   `--root`: its files, default `%LOCALAPPDATA%\winlinux-containerd`. `--content`: containerd's content store, default
   `%ProgramData%\containerd\root\io.containerd.content.v1.content`; needed when containerd's `root` is another one.

## Use

`ctr` on Windows takes only a Windows manifest out of a multi-platform image. Give the tag to the Linux manifest once:
```powershell
$i = 'docker.io/library/alpine'
ctr images pull --platform linux/amd64 --snapshotter winlinux "${i}:3.20"
$index = (ctr images ls "name==${i}:3.20" | Select-Object -Last 1).Split()  | Where-Object { $_ -like 'sha256:*' }
$linux = ((ctr content get $index | ConvertFrom-Json).manifests |
  Where-Object { $_.platform.os -eq 'linux' -and $_.platform.architecture -eq 'amd64' }).digest
ctr images pull --platform linux/amd64 --snapshotter winlinux "${i}@$linux"
ctr images tag --force "${i}@$linux" "${i}:3.20"
```
Then:
```
ctr run --snapshotter winlinux --runtime io.containerd.winlinux.v1 --rm docker.io/library/alpine:3.20 test /bin/echo ok
```
In Git Bash put `MSYS_NO_PATHCONV=1` before it.

## Tests
- `cargo test -p containerd-shim`: protocols, spec mapping, the snapshotter through its pipe.
- `cargo test -p containerd-shim -- --ignored` (needs `alpine:3.20` and `WINLINUX_EXE`): the test plays containerd
  against the real programs.
- Workflow `containerd`: `scripts/containerd-test.sh` with the real containerd 2.0.7 and 2.4.3 on Windows. containerd is not
  installed on the development machine.

## Design
- **Crates.** `containerd-shim` 0.12 does not build here (`getrandom` 0.4: raw-dylib) and brings 130 crates;
  `containerd-snapshots`/tonic need `protoc`. So `pb.rs` and `ttrpc.rs` are written by hand. gRPC is HTTP/2: crate `h2`,
  which needs tokio. **tokio is pinned to 1.54.1**: 1.55 brings a windows-link with raw-dylib.
- **Layers.** containerd's differs write files into a mounted directory, which a winlinux layer is not. The
  snapshotter returns mounts of the type `winlinux`; only our differ takes them (others get "not implemented", and
  containerd asks the next differ). The differ reads the layer from the content store's directory and unpacks it with the
  code of `winlinux pull`. It returns the hash of the uncompressed tar, which containerd compares with the image config.
- **Store.** One of its own, not that of `winlinux pull` and dockerd: each side deletes layers that it does not know to
  be in use. A snapshot is an image record `snap-ID`; layers go with the last record that names them, file contents
  on containerd's `Cleanup` call after its garbage collection, if no container runs.
- **Container.** The snapshot's id is winlinux's container id, so the container's files belong to the snapshot:
  a second task on the same container finds them, and `Remove` deletes them.
- **Shim.** `start` leaves a `serve` process behind and prints its pipe. That process must not inherit the output of
  `start` (containerd waits for its end) nor stay in the bundle's directory (Windows would not delete it). It is in a
  kill-on-close job: a container never outlives its shim, so `delete` has nothing to do but say 137.
- **Exit.** Published when the process has ended and its output is passed on, at most 2 s later.
- The specs that `ctr` makes on Windows are Windows specs, also for our containers. `spec.rs` takes both kinds.

## Limits
- The network is winlinux's bridge (172.30.0.x, from Windows 127.30.0.x). No CNI, no published ports.
- Clear errors: OCI hooks (Linux programs of the host), a read-only root, checkpoints, mount types other than bind and
  tmpfs, stdio through `file://` and `binary://` (so `nerdctl run -d` and its logs).
- Not implemented: pause, resume, update, stats, `ctr snapshots diff`, `nerdctl commit`.
- Ignored: capabilities, rlimits, seccomp and additional groups of the spec; the container gets what `winlinux run` gives.
- A command that does not exist is exit code 127 with a message on stderr, not an error of `Start`.
- `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf` are mounted read-only if the spec mounts them.
- Kubernetes (CRI), nerdctl and containerd as a Windows service were not tried.
