<#
.SYNOPSIS
  Deterministic bootstrap + smoke gate for the winlinux workspace.
.DESCRIPTION
  -Setup     only prepare toolchain shims (.tools/dlltool.exe, .cargo/config.toml)
  -Quick     setup + fmt check + clippy + unit tests + fixtures + fixture smoke runs
  -Stage N   setup + the full exit gate for stage N (needs network for image pulls)
  Stage gates run builds and pulls first, then the container steps in $Shards parallel
  processes (-Serial: one after another). Dependent and timing-sensitive steps (bind
  mounts, limits, dockerd) stay together, in order, in shard 1.
  Verbose output goes to .harness/logs/; only summaries are printed.
  GATE_ONLY=REGEX: besides the builds only the steps whose names match, and the pulls.
  GATE_LEVEL=1: without what level 0 has shown (fmt, clippy, unit tests) and without dockerd, unless GATE_DOCKER=1.
  GATE_PREBUILT=1: target/release, target/fixtures and target/fixtures-arm64 are there already.
  With GATE_KEEP_GOING=1 (the "ci" workflow) a failed step does not end the run: all of
  them are listed at the end, which is red all the same.
#>
param([switch]$Setup, [switch]$Quick, [int]$Stage = -1, [switch]$Serial, [string]$Shard = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root
New-Item -ItemType Directory -Force .harness/logs | Out-Null
# PowerShell 5.1 begins what it pipes to a program with a byte order mark if the console is at UTF-8 at that moment, and
# winlinux sets that while it runs: the shards share one console (F172). Without a mark, whatever the console is at.
[Console]::InputEncoding = New-Object Text.UTF8Encoding $false

# --- Toolchain -----------------------------------------------------------
# rust-toolchain.toml selects x86_64-pc-windows-gnu (no MSVC here) and the
# musl target for fixtures. raw-dylib is avoided via vendor/windows-link (HANDOFF.md).
if (-not $env:GATE_PREBUILT) { rustup show active-toolchain | Out-Null }
if ($Setup) { Write-Host 'setup ok'; exit 0 }

$Shards = 3
if ($Stage -ge 1 -and -not $Serial -and -not $Shard) {
  $self = "-NoProfile -File `"$PSCommandPath`" -Stage $Stage -Shard"
  $bad = $red = 0
  foreach ($group in @('prep'), @(1..$Shards)) {
    $ps = @(foreach ($g in $group) {
        $p = Start-Process powershell -ArgumentList "$self $g" -PassThru -NoNewWindow -RedirectStandardOutput ".harness/logs/shard-$g.txt"
        $null = $p.Handle # keeps ExitCode readable
        $p
      })
    $ps | Wait-Process
    foreach ($g in $group) { Get-Content ".harness/logs/shard-$g.txt" | Write-Host }
    $bad = @($ps | Where-Object { $_.ExitCode -ne 0 }).Count
    if ($bad -and -not ($env:GATE_KEEP_GOING -and (Test-Path target/release/winlinux.exe))) { exit 1 }
    $red += $bad
  }
  if ($red) { exit 1 }
  Write-Host 'ALL GREEN'
  exit 0
}
$script:stepNo = 0
$script:failed = @()
$step = Join-Path $root ".harness/logs/step-$(if ($Shard) { $Shard } else { 'all' }).txt"
if ($env:GATE_KEEP_GOING) {
  Set-Content $step ''
  Start-Process powershell -ArgumentList "-NoProfile -File `"$PSScriptRoot/gate-watch.ps1`" -Parent $PID -File `"$step`"" -WindowStyle Hidden
}
function Stop-Gate($name) {
  $script:failed += $name
  if (-not $env:GATE_KEEP_GOING -or $name -like 'build-*') { exit 1 }
}
# Does this process skip step $name? (never without -Shard)
function Test-Skip($name) {
  if (-not $Shard) { return $false }
  if ($env:GATE_LEVEL -eq '1' -and $name -match '^(fmt|clippy|unit-tests)$') { return $true }
  if ($env:GATE_LEVEL -eq '1' -and $env:GATE_DOCKER -ne '1' -and $name -match '^(s5-|pull-docker-cli$)') { return $true }
  if ($env:GATE_PREBUILT -and $name -match '^build-') { return $true }
  $prep = $name -match '^(fmt|clippy|linux-truth|build-.*|unit-tests|pull-.*)$'
  if ($env:GATE_ONLY -and $name -ne 's5-' -and $name -notmatch '^(linux-truth|build-|pull-)' -and $name -notmatch $env:GATE_ONLY) { return $true }
  if ($Shard -eq 'prep') { return -not $prep }
  if ($prep) { return $true }
  if ($name -match '^(s3-bind|s4-|s5-)') { return $Shard -ne '1' }
  return (($script:stepNo++) % $Shards) + 1 -ne [int]$Shard
}

function Invoke-Step($name, [scriptblock]$cmd) {
  if (Test-Skip $name) { return }
  Invoke-Always $name $cmd
}

function Invoke-Always($name, [scriptblock]$cmd) {
  $log = ".harness/logs/$name.log"
  $ErrorActionPreference = 'Continue' # PS 5.1 turns native stderr into errors; judge by exit code
  if ($env:GATE_KEEP_GOING) { Set-Content $step $name -ErrorAction SilentlyContinue }
  $global:LASTEXITCODE = 0 # not that of the step before
  $sw = [Diagnostics.Stopwatch]::StartNew()
  & $cmd *> $log
  $code = $LASTEXITCODE
  if ($code -ne 0) {
    Write-Host "FAIL $name (exit $code) -- see $log; first errors:"
    Select-String -Path $log -Pattern '^(error|warning: unused|FAILED|panicked|test .* FAILED)' | Select-Object -First 20 | ForEach-Object { Write-Host "  $($_.Line)" }
    Stop-Gate $name
    return
  }
  Write-Host ("ok   {0} ({1:n1}s)" -f $name, $sw.Elapsed.TotalSeconds)
}

# Step whose log must also contain $pattern (regex) -- for real-image behaviour checks.
function Invoke-Expect($name, $pattern, [scriptblock]$cmd) {
  if (Test-Skip $name) { return }
  $before = $script:failed.Count
  Invoke-Always $name $cmd
  if ($script:failed.Count -ne $before) { return }
  if (-not (Select-String -Path ".harness/logs/$name.log" -Pattern $pattern -Quiet)) {
    Write-Host "FAIL $name -- output lacks /$pattern/ (see .harness/logs/$name.log)"
    Stop-Gate $name
  }
}

Invoke-Step 'fmt' { cargo fmt --all --check }
Invoke-Step 'clippy' { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-Step 'linux-truth' { python scripts/ci/truth.py check } # is what the fixtures say of Linux true?
Invoke-Step 'build-fixtures' { powershell -NoProfile -File scripts/dev/build-fixtures.ps1 }
if ($Stage -ge 6) { Invoke-Step 'build-fixtures-arm64' { powershell -NoProfile -File scripts/dev/build-fixtures.ps1 -Arch aarch64 } }
Invoke-Step 'unit-tests' { cargo test --workspace --no-fail-fast }

if ($Stage -ge 0) {
  Invoke-Step 'build-release' { cargo build --release -p cli-runner -p docker-api }
  $wl = Join-Path $root 'target/release/winlinux.exe'
  if ($Stage -ge 0) {
    foreach ($img in 'alpine:3.20', 'debian:bookworm-slim') {
      Invoke-Step "pull-$($img -replace '[:/]','_')" { & $wl pull $img }
    }
    Invoke-Step 'inspect-fs-alpine' { & $wl inspect-fs alpine:3.20 /bin }
  }
  if ($Stage -ge 1) {
    Invoke-Expect 's1-busybox-ls' ' bin$' { & $wl run alpine:3.20 /bin/busybox ls -la / }
    Invoke-Expect 's1-sh-redirect' '^got-hello$' { & $wl run alpine:3.20 /bin/sh -c 'echo hello > /tmp/a; read x < /tmp/a; echo got-$x' }
    Invoke-Expect 's1-debian-ls' ' bash$' { & $wl run debian:bookworm-slim /bin/ls -la /usr/bin }
    Invoke-Expect 's1-debian-bash' '^42$' { & $wl run debian:bookworm-slim bash -c 'echo $((6*7))' }
  }
  if ($Stage -ge 2) {
    # fixtures that end with a deliberate non-zero code map it to 0 when it is the expected one
    Invoke-Expect 's2-threads-fixture' '^threads OK$' { & $wl run --host-elf target/fixtures/threads alpine:3.20; if ($LASTEXITCODE -eq 5) { $global:LASTEXITCODE = 0 } }
    # D-G24: thousands of tgkills into fs:-stub-heavy code never corrupt a register
    Invoke-Expect 's2-sigstress-fixture' '^sigstress OK$' { & $wl run --host-elf target/fixtures/sigstress alpine:3.20 }
    Invoke-Expect 's2-signals-fixture' '^signals OK$' { & $wl run --host-elf target/fixtures/signals alpine:3.20; if ($LASTEXITCODE -eq 7) { $global:LASTEXITCODE = 0 } }
  }
  if ($Stage -ge 3) {
    Invoke-Expect 's3-fork-fixture' '^fork_pipe OK$' { & $wl run --host-elf target/fixtures/fork_pipe alpine:3.20 }
    Invoke-Expect 's3-alpine-pipeline' '^alpine-release$' { & $wl run alpine:3.20 sh -c 'ls /etc | head -1' }
    Invoke-Expect 's3-debian-pipeline' '^there$' { & $wl run debian:bookworm-slim bash -c 'echo hello-world | sed s/world/there/ | cut -d- -f2 | cat' }
    Invoke-Expect 's3-sigpipe' '^y$' { & $wl run alpine:3.20 sh -c 'yes | head -1' }
    Invoke-Expect 's3-net-fixture' '^net OK$' { & $wl run --host-elf target/fixtures/net alpine:3.20 }
    Invoke-Expect 's3-sockets-fixture' '^sockets OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/sockets alpine:3.20 }
    # Windows Server does not send the type of service that a socket asks for
    $tos = if ((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').InstallationType -like 'Server*') { '-e', 'HOST_WITHOUT_TOS=1' }
    Invoke-Expect 's3-inet-fixture' '^inet OK$' { & $wl run @tos --host-elf target/fixtures/inet alpine:3.20 }
    Invoke-Expect 's3-unix-fixture' '^unix OK$' { & $wl run --host-elf target/fixtures/unix alpine:3.20 }
    # AF_UNIX: what the two ends know of each other (full and closed datagram sockets, credentials, names, signals)
    Invoke-Expect 's3-unix-peers-fixture' '^unix_peers OK$' { & $wl run --host-elf target/fixtures/unix_peers alpine:3.20 }
    # IP_RECVERR, ICMP for traceroute, inodes and counters in /proc/net, what `ip` asks by netlink
    Invoke-Expect 's3-netdiag-fixture' '^netdiag OK$' { & $wl run --host-elf target/fixtures/netdiag alpine:3.20 }
    # AF_PACKET as tcpdump uses it: this container's own TCP on lo and its own address
    Invoke-Expect 's3-packet-fixture' '^packet OK$' { & $wl run --network bridge --host-elf target/fixtures/packet alpine:3.20 }
    Invoke-Expect 's3-shm-fixture' '^shm OK$' { & $wl run --host-elf target/fixtures/shm alpine:3.20 }
    # madvise/mprotect/mincore/mlock/msync semantics (D-G3..D-G11)
    Invoke-Expect 's3-memadv-fixture' '^memadv OK$' { & $wl run --host-elf target/fixtures/memadv alpine:3.20 }
    # one [stack] line, no guard/MAP_STACK duplicates: musl Ruby reads the first (D94)
    Invoke-Expect 's3-maps-stack' '^1$' { & $wl run alpine:3.20 sh -c 'grep -c stack /proc/self/maps' }
    Invoke-Expect 's3-epoll-fixture' '^epoll OK$' { & $wl run --host-elf target/fixtures/epoll alpine:3.20 }
    Invoke-Expect 's3-sleeps-fixture' '^sleeps OK$' { & $wl run --host-elf target/fixtures/sleeps alpine:3.20 }
    Invoke-Expect 's3-timers-fixture' '^timers OK$' { & $wl run --host-elf target/fixtures/timers alpine:3.20 }
    Invoke-Expect 's3-restart-fixture' '^restart OK$' { & $wl run --host-elf target/fixtures/restart alpine:3.20 }
    # SA_RESTART does not restart a socket call with SO_RCVTIMEO or SO_SNDTIMEO
    Invoke-Expect 's3-socktimeo-fixture' '^socktimeo OK$' { & $wl run --host-elf target/fixtures/socktimeo alpine:3.20 }
    Invoke-Expect 's3-locks-fixture' '^locks OK$' { & $wl run --host-elf target/fixtures/locks alpine:3.20 }
    # wait/auto-reap/pgrp selectors, signal right after fork, init survives kill -9, FIN at exit
    Invoke-Expect 's3-children-fixture' '^children OK$' { & $wl run --host-elf target/fixtures/children alpine:3.20 }
    # blocked signals to a child that was just forked stay pending (F169)
    Invoke-Expect 's3-forksig-fixture' '^forksig OK$' { & $wl run --host-elf target/fixtures/forksig alpine:3.20 }
    # zombies and S state in /proc, subreaper/orphans, CLONE_PARENT, kill permissions
    Invoke-Expect 's3-procs-fixture' '^procs OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/procs alpine:3.20 }
    # a process in its parent's memory (CLONE_VM alone), which traces it: LeakSanitizer
    Invoke-Expect 's3-vmtask-fixture' '^vmtask OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/vmtask alpine:3.20 }
    # what /proc says of another process
    Invoke-Expect 's3-procview-fixture' '^procview OK$' { & $wl run --host-elf target/fixtures/procview alpine:3.20 }
    # faults and signals on small stacks (Go) write nothing below the stack pointer
    Invoke-Expect 's3-gostack-fixture' '^gostack OK$' { & $wl run --host-elf target/fixtures/gostack alpine:3.20 }
    # a used-up stack still reaches the SIGSEGV handler on the alternate stack
    Invoke-Expect 's3-overflow-fixture' '^overflow OK$' { & $wl run --host-elf target/fixtures/overflow alpine:3.20 }
    Invoke-Expect 's3-vdso-fixture' '^vdso OK$' { & $wl run --host-elf target/fixtures/vdso alpine:3.20 }
    # what differs between x86-64 and arm64 at the system call border; s6 has it for arm64
    Invoke-Expect 's3-arch-fixture' '^arch OK$' { & $wl run --security-opt seccomp=unconfined --tmpfs /q:size=1m --host-elf target/fixtures/arch alpine:3.20 }
    # a GS base of the program's own, and the page that Windows keeps for itself (userland.rs)
    Invoke-Expect 's3-gs-fixture' '^gs OK$' { & $wl run --host-elf target/fixtures/gs alpine:3.20 }
    # terabytes at fixed places, as programs built with a sanitizer have them (mem.rs, ensure_most)
    Invoke-Expect 's3-shadow-fixture' '^shadow OK$' { & $wl run --host-elf target/fixtures/shadow alpine:3.20 }
    # holes take no space: ftruncate, st_blocks, SEEK_HOLE, PUNCH_HOLE (sparse.rs); also on a tmpfs and a bind mount
    Invoke-Expect 's3-sparse-fixture' '^sparse OK$' { & $wl run --host-elf target/fixtures/sparse alpine:3.20 }
    Invoke-Expect 's3-sparse-tmpfs' '^sparse OK$' { & $wl run --tmpfs /tmp --host-elf target/fixtures/sparse alpine:3.20 }
    Invoke-Expect 's3-sparse-mount' '^sparse OK$' { & $wl run -v "$PWD/target:/d" -e DIR=/d --host-elf target/fixtures/sparse alpine:3.20 }
    # raw syscall instructions in code that the program writes itself (mem/jit.rs)
    Invoke-Expect 's3-jit-fixture' '^jit OK$' { & $wl run --host-elf target/fixtures/jit alpine:3.20 }
    # core-dump bit, SIGSEGV for an unwritable frame, queued signals and argument checks
    Invoke-Expect 's3-sigerrs-fixture' '^sigerrs OK$' { & $wl run --host-elf target/fixtures/sigerrs alpine:3.20 }
    # job control: SIGSTOP/SIGCONT, wait4 WUNTRACED/WCONTINUED, SIGTERM held while stopped
    Invoke-Expect 's3-jobctl-fixture' '^jobctl OK$' { & $wl run --host-elf target/fixtures/jobctl alpine:3.20 }
    # software ptys (E1): ldisc, ctty, ^C/SIGWINCH/SIGHUP, EIO
    Invoke-Expect 's3-pty-fixture' '^pty OK$' { & $wl run --host-elf target/fixtures/pty alpine:3.20 }
    # seccomp filters (D99): nnp/EACCES, ERRNO, TRAP siginfo, KILL_PROCESS, fork inheritance, strict
    Invoke-Expect 's3-seccomp-fixture' '^seccomp OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/seccomp alpine:3.20 }
    Invoke-Expect 's3-splice-fixture' '^splice OK$' { & $wl run --host-elf target/fixtures/splice alpine:3.20 }
    Invoke-Expect 's3-fileops-fixture' '^fileops OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/fileops alpine:3.20 }
    Invoke-Expect 's3-fsem-fixture' '^fsem OK$' { & $wl run --host-elf target/fixtures/fsem alpine:3.20 }
    Invoke-Expect 's3-memfd-fixture' '^memfd OK$' { & $wl run --host-elf target/fixtures/memfd alpine:3.20 }
    # MariaDB 11: entrypoint init (temp server), InnoDB redo log via MAP_SHARED_VALIDATE mmap, gosu
    Invoke-Step 'pull-mariadb' { & $wl pull mariadb:11 }
    Invoke-Expect 's3-mariadb' '^2-a,b-0$' { & $wl run -e MARIADB_ROOT_PASSWORD=pw mariadb:11 bash -c 'docker-entrypoint.sh mariadbd > /tmp/db.log 2>&1 & for i in $(seq 1 150); do [ $(grep -c ready.for.connections /tmp/db.log) -ge 2 ] && break; sleep 1; done; r=$(mariadb -uroot -ppw -N -e ''create database t; create table t.x(a int primary key, b text) engine=InnoDB; insert into t.x values (1,0x61),(2,0x62); select concat(count(*),0x2d,group_concat(b)) from t.x''); echo $r-$(grep -ci .error. /tmp/db.log); mariadb-admin -uroot -ppw shutdown; wait' }
    # HotSpot JVM (temurin 21): single-file source launch compiles with javac in-process
    Invoke-Step 'pull-jdk' { & $wl pull eclipse-temurin:21-jdk-alpine }
    Invoke-Expect 's3-java' '^sum=3142690 child=child rc=0 ' { & $wl run -v ('{0}:/src:ro' -f (Join-Path $root 'tests/java')) eclipse-temurin:21-jdk-alpine java /src/H.java }
    # fork with memory at a fixed low address, like HotSpot's heap (F79)
    Invoke-Expect 's3-forklow-fixture' '^forklow OK$' { & $wl run --host-elf target/fixtures/forklow alpine:3.20 }
    # DAC permission checks (C1)
    # chroot(2): absolute paths, .. and symlinks stay inside; inherited by fork
    Invoke-Expect 's3-chroot-fixture' '^chroot OK$' { & $wl run --host-elf target/fixtures/chroot alpine:3.20 }
    Invoke-Expect 's3-perm-fixture' '^perm OK$' { & $wl run --host-elf target/fixtures/perm alpine:3.20 }
    # --cap-drop / --cap-add as in docker: the sets of root and what hangs on them
    Invoke-Expect 's3-cap-options' '^0000000000000001-chowned-denied$' { & $wl run --cap-drop ALL --cap-add CHOWN alpine:3.20 sh -c 'printf %s- $(awk ''/CapEff/ {print $2}'' /proc/self/status); touch /tmp/a; chown 5:5 /tmp/a && printf chowned-; chmod 0 /tmp/a 2>/dev/null || echo denied' }
    # what Docker's default seccomp profile refuses (the fixtures above that call such run without it)
    Invoke-Expect 's3-seccomp-profile' '^conform OK$' { & $wl run --host-elf target/fixtures/conform alpine:3.20 /conform profile }
    Invoke-Expect 's3-dac-nobody' '^denied-denied-ok$' { & $wl run --user nobody alpine:3.20 sh -c 'cat /etc/shadow 2>/dev/null || printf denied-; touch /x 2>/dev/null || printf denied-; touch /tmp/y && echo ok' }
    # pidfd_open/send_signal/waitid(P_PIDFD), clone3 thread + fork + CLONE_PIDFD (B7/B8)
    Invoke-Expect 's3-pidfd-fixture' '^pidfd OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/pidfd alpine:3.20 }
    # shared memory at any page, files that change size under a mapping, mlock, mseal (D1, D2)
    Invoke-Expect 's3-mapping-fixture' '^mapping OK$' { & $wl run --host-elf target/fixtures/mapping alpine:3.20 }
    # SysV semaphores and message queues; shared memory outlives its creator (A15)
    Invoke-Expect 's3-sysvipc-fixture' '^sysvipc OK$' { & $wl run --host-elf target/fixtures/sysvipc alpine:3.20 }
    # POSIX message queues (A15) and Linux AIO (A14)
    Invoke-Expect 's3-mqueue-fixture' '^mqueue OK$' { & $wl run --host-elf target/fixtures/mqueue alpine:3.20 }
    Invoke-Expect 's3-aio-fixture' '^aio OK$' { & $wl run --host-elf target/fixtures/aio alpine:3.20 }
    # io_uring, which Docker's own seccomp profile refuses (P3)
    Invoke-Expect 's3-uring-fixture' '^uring OK$' { & $wl run --security-opt seccomp=unconfined --tmpfs /q:size=1m --host-elf target/fixtures/uring alpine:3.20 }
    Invoke-Expect 's3-pipes-fixture' '^pipes OK$' { & $wl run --host-elf target/fixtures/pipes alpine:3.20 }
    Invoke-Expect 's3-python-pidfd' '^True 1 1 7$' { & $wl run python:3.12-slim python3 -c 'import os,select,time; p=os.fork(); (time.sleep(0.3), os._exit(7)) if p==0 else None; fd=os.pidfd_open(p); q=select.poll(); q.register(fd,select.POLLIN); a=q.poll(0); b=q.poll(10000); r=os.waitid(os.P_PIDFD,fd,os.WEXITED); print(a==[], len(b), r.si_code, r.si_status)' }
    Invoke-Expect 's3-stop-term-cont' '^T-alive-143$' { & $wl run alpine:3.20 sh -c 'sleep 5 & p=$!; sleep 0.3; kill -STOP $p; sleep 0.3; read x y s z < /proc/$p/stat; kill -TERM $p; sleep 0.3; kill -0 $p && a=alive; kill -CONT $p; wait $p; echo $s-$a-$?' }
    Invoke-Expect 's3-rlimits-fixture' '^rlimits OK$' { & $wl run --host-elf target/fixtures/rlimits alpine:3.20 }
    Invoke-Expect 's3-futex-ops-fixture' '^futex_ops OK$' { & $wl run --host-elf target/fixtures/futex_ops alpine:3.20 }
    # flags, errors and order of checks in open/exec/clone/futex/wait/mmap, fault siginfo
    Invoke-Expect 's3-conform-fixture' '^conform OK$' { & $wl run --security-opt seccomp=unconfined --host-elf target/fixtures/conform alpine:3.20 }
    Invoke-Expect 's3-ptrace-fixture' '^ptrace OK$' { & $wl run --host-elf target/fixtures/ptrace alpine:3.20 }
    # D159: processes reach each other's memory by asking, forks send theirs through a section
    Invoke-Expect 's3-crossmem-fixture' '^crossmem OK$' { & $wl run --host-elf target/fixtures/crossmem alpine:3.20 }
    Invoke-Expect 's3-fdident-fixture' '^fdident OK$' { & $wl run --host-elf target/fixtures/fdident alpine:3.20 }
    Invoke-Expect 's3-inotify-fixture' '^inotify OK$' { & $wl run --host-elf target/fixtures/inotify alpine:3.20 }
    Invoke-Expect 's3-inotifyd' '^n\s/tmp/w\shello$' { & $wl run alpine:3.20 sh -c 'mkdir -p /tmp/w; inotifyd - /tmp/w:n > /tmp/out & sleep 1; touch /tmp/w/hello; sleep 1; cat /tmp/out; kill %1' }
    Invoke-Expect 's3-python-inotify' '^py-ev True pyx$' { & $wl run python:3.12-slim python3 -c 'import os,ctypes,struct;l=ctypes.CDLL(None);fd=l.inotify_init1(0);w=l.inotify_add_watch(fd,b''/tmp'',0x100);open(''/tmp/pyx'',''w'').close();d=os.read(fd,64);print(''py-ev'',struct.unpack(''iIII'',d[:16])[1]==0x100,d[16:].rstrip(b''\0'').decode())' }
    Invoke-Expect 's3-python-memfd-fork' '^mfd-c-t-c$' { & $wl run python:3.12-slim python3 -c 'import os,tempfile,sys; fd=os.memfd_create(chr(109)); os.write(fd,bytes([109,102,100,45])); t=tempfile.TemporaryFile(); p=os.fork(); (sys.stdout.write(os.pread(fd,4,0).decode()+chr(99)+chr(45)), sys.stdout.flush(), t.write(bytes([116,45,99])), t.flush(), os._exit(0)) if p==0 else None; os.waitpid(p,0); t.seek(0); print(t.read().decode())' }
    # mkfifo: reader-first, writer-first (blocks until a reader), O_RDWR open
    # fork children share the parent's file offset (fpos.rs)
    Invoke-Expect 's3-shared-offset' '^abcd$' { & $wl run alpine:3.20 sh -c 'exec 4>/tmp/f; echo a >&4; sh -c ''echo b >&4''; (echo c >&4); echo d >&4; tr -d ''\n'' </tmp/f; echo' }
    # `wait`: ash has no SA_RESTART on SIGCHLD, so an exiting writer would EINTR the next FIFO open (Linux too)
    Invoke-Expect 's3-fifo' '^got-line-ok$' { & $wl run alpine:3.20 sh -c 'mkfifo /tmp/f && test -p /tmp/f && echo hello > /tmp/f & until test -p /tmp/f; do sleep 0.05; done; read y < /tmp/f; wait; echo line > /tmp/f & read x < /tmp/f; exec 3<>/tmp/f; echo got-$x-ok' }
    # proctab: pgrep sees the child, kill 0 reaches the group, init ignores its own SIGTERM
    Invoke-Expect 's3-pgroup-kill0' '^alive-143$' { & $wl run alpine:3.20 sh -c 'sleep 30 & pgrep sleep >/dev/null && kill 0; wait $!; echo alive-$?' }
    Invoke-Expect 's3-ip-addr' 'inet 127\.0\.0\.1/8 scope host lo' { & $wl run alpine:3.20 ip addr show lo }
    Invoke-Expect 's3-busybox-timeout' '^rc=143$' { & $wl run alpine:3.20 sh -c 'timeout 1 sleep 5; echo rc=$?' }
    Invoke-Expect 's3-coreutils-timeout' '^rc=124$' { & $wl run debian:bookworm-slim bash -c 'timeout 0.3 sleep 3; echo rc=$?' }
    # D32: a pending signal interrupts wait (trap handler runs while waiting).
    Invoke-Expect 's3-trap-wait' '^got$' { & $wl run debian:bookworm-slim bash -c 'h() { echo got; kill $c; exit 0; }; sleep 30 & c=$!; trap h TERM; (sleep 0.3; kill -TERM $$) & wait $c; echo not-here' }
    Invoke-Step 'pull-python' { & $wl pull python:3.12-slim; if ($LASTEXITCODE -eq 0) { & $wl pull python:3.12-alpine } }
    # D30: SIGALRM reaches a thread spinning in bytecode without syscalls.
    Invoke-Expect 's3-alarm-spin' '^ok$' { & $wl run python:3.12-slim python3 -c 'import signal,os; signal.signal(14, lambda *a: print(chr(111)+chr(107), flush=True) or os._exit(0)); signal.alarm(1); sum(1 for _ in iter(int,1))' }
    Invoke-Expect 's3-python-mp-pool' '^\[1, 4, 9\]$' { & $wl run python:3.12-slim python3 -c 'import multiprocessing as m; print(m.Pool(2).map(abs,[-1,-4,-9]))' }
    # C-G1..G3: racing mkdir/O_EXCL have one winner, racing copy-ups lose no write, rename-over is never ENOENT
    Invoke-Expect 's3-fs-races' '^races mkdir=4 excl=4 copyup=X{16} missing=0 final=v40$' { & $wl run alpine:3.20 sh -c ((Get-Content -Raw scripts/ci/fs-races.sh) -replace '\r', '') }
    # C-G6/C-G7: st_ino survives copy-up; a write moves the file's mtime, a create the dir's
    Invoke-Expect 's3-fs-ino-times' '^fs-meta-ok$' { & $wl run alpine:3.20 sh -c 'a=$(stat -c %i /etc/passwd); m=$(stat -c %Y /etc/passwd); d=$(stat -c %Y /etc); sleep 1.1; echo x >> /etc/passwd; touch /etc/n; [ $(stat -c %i /etc/passwd) = $a ] && [ $(stat -c %Y /etc/passwd) -gt $m ] && [ $(stat -c %Y /etc) -gt $d ] && echo fs-meta-ok' }
    Invoke-Expect 's3-mkdir-p-root' '^ok$' { & $wl run alpine:3.20 sh -c 'mkdir -p /proc /tmp/a/b && echo ok' }
    # EF-runcfg: --user via the image's /etc/passwd + /etc/group, env dedup by key, -w creation
    Invoke-Expect 'ef-runcfg-user' '^uid=65534\(nobody\) gid=65534\(nobody\) groups=65534\(nobody\) HOME=/$' { & $wl run -u nobody alpine:3.20 sh -c 'echo $(id) HOME=$HOME' }
    Invoke-Expect 'ef-runcfg-env' '^2-1-/x/y$' { & $wl run -e A=1 -e A=2 -w /x/y alpine:3.20 sh -c 'echo $A-$(env | grep -c ^A=)-$(pwd)' }
    # EF-G23 rlimits: soft/hard store, no CAP_SYS_RESOURCE, /proc/self/limits
    Invoke-Expect 'ef-rlimit' '^eperm-Max open files +4096 +4096 +files' { & $wl run alpine:3.20 sh -c 'ulimit -n 4096; ulimit -Hn 9999 2>/dev/null || echo -n eperm-; grep open.files /proc/self/limits' }
    # RLIMIT_FSIZE: dd past the limit dies of SIGXFSZ (shell reports 153), like Linux
    Invoke-Expect 'ef-rlimit-fsize' '^153$' { & $wl run alpine:3.20 sh -c '(ulimit -f 1; dd if=/dev/zero of=/tmp/x bs=1k count=10 2>/dev/null); echo $?' }
    # EF-G12/G24: getrusage (GetProcessTimes/maxrss), times(), sysinfo (same source as /proc/meminfo)
    Invoke-Expect 'ef-rusage' '^True True True$' { & $wl run python:3.12-slim python3 -c 'import resource as r,os; u=r.getrusage(r.RUSAGE_SELF); print(u.ru_maxrss>1000, os.times().elapsed>0, os.sysconf(''SC_PHYS_PAGES'')*os.sysconf(''SC_PAGE_SIZE'')>1<<28)' }
    # EF-G15/G16/G32-36: /proc/sys table, cpuinfo from CPUID, /proc/cgroups, statm with real rss
    Invoke-Expect 'ef-procfs' '^4096-(\d+)-\1-#sub-[1-9]\d*$' { & $wl run alpine:3.20 sh -c 'echo $(cat /proc/sys/net/core/somaxconn)-$(grep -c ^processor /proc/cpuinfo)-$(nproc)-$(head -c4 /proc/cgroups)-$(cut -d\  -f2 /proc/self/statm)' }
    # EF-G4: no console => no controlling tty: /dev/tty ENXIO, no /dev/console (stdin piped so it holds in a terminal too)
    Invoke-Expect 'ef-dev-tty' '^enxio-nocons$' { '' | & $wl run alpine:3.20 sh -c 'true 2>/dev/null >/dev/tty && echo tty || echo -n enxio-; ls /dev/console 2>/dev/null || echo nocons' }
    Invoke-Step 'pull-nginx' { & $wl pull nginx:alpine }
    # prefork server: master + 2 workers over EPOLLET, HTTP 200, graceful quit (SIGQUIT via channel)
    Invoke-Expect 's3-nginx' '^served-2-quit-ok$' { & $wl run nginx:alpine sh -c 'sed -i s/80/18080/ /etc/nginx/conf.d/default.conf; sed -i s/auto/2/ /etc/nginx/nginx.conf; nginx 2>/dev/null; sleep 1; r=$(wget -qO- http://127.0.0.1:18080/ | grep -c Welcome); nginx -s quit 2>/dev/null; sleep 2; pgrep nginx || echo served-$r-quit-ok' }
    # bridge network (bridge.rs): two servers on :80, -p from Windows, container -> container, exec -t
    Invoke-Expect 's3-net-bridge-fixture' '^net OK$' { & $wl run --network bridge --host-elf target/fixtures/net alpine:3.20 }
    # as on a Windows that refuses the sender's address with each datagram (F185)
    Invoke-Expect 's3-net-bridge-refused' '^net OK$' { try { $env:WINLINUX_NO_PKTINFO = '1'; & $wl run --network bridge --host-elf target/fixtures/net alpine:3.20 } finally { Remove-Item Env:WINLINUX_NO_PKTINFO } }
    Invoke-Expect 's3-dockerenv' '^0 regular empty file$' { & $wl run alpine:3.20 stat -c '%s %F' /.dockerenv }
    Invoke-Expect 's3-net-none' '^0-1$' { & $wl run --network none alpine:3.20 sh -c 'wget -T3 -qO- http://1.1.1.1 2>/dev/null; echo $(ip addr | grep -c eth0)-$?' }
    Invoke-Expect 's3-bridge-exec' '^ok-200-200-nginx-web2-172.29.0.2-/dev/pts/1-7$' {
      $ps = @(foreach ($i in 2, 3) {
          Start-Process -FilePath $wl -ArgumentList @('run', '-p', "2908$($i):80", '--ip', "172.29.0.$i", '--hostname', "web$i", '--cid', "9a7e0000000$i", 'nginx:alpine') -PassThru -WindowStyle Hidden
        })
      try {
        $codes = foreach ($i in 2, 3) {
          $c = '000'
          for ($n = 0; $n -lt 50 -and $c -ne '200'; $n++) { Start-Sleep -Milliseconds 200; $c = curl.exe -s -o NUL -w '%{http_code}' "http://127.0.0.1:2908$i/" }
          $c
        }
        $title = & $wl exec 9a7e00000002 sh -c 'wget -qO- http://172.29.0.3/ | grep -o nginx | head -1'
        $id = & $wl exec 9a7e00000002 sh -c 'echo $(hostname)-$(hostname -i)'
        $tty = '' | & $wl exec -t 9a7e00000002 sh -c 'tty; exit 7'
        "ok-$($codes -join '-')-$title-$id-$((-join $tty).Trim())-$LASTEXITCODE"
      } finally { $ps | Stop-Process -Force }
      $global:LASTEXITCODE = 0
    }
    Invoke-Step 'pull-redis' { & $wl pull redis:7-alpine }
    # fork snapshot (BGSAVE) of a 20k-key dataset, then reload it in a new server
    Invoke-Expect 's3-redis-bgsave' '^20000$' { & $wl run redis:7-alpine sh -c 'cd /data; redis-server --port 16379 --daemonize yes --enable-debug-command yes >/dev/null; sleep 0.5; redis-cli -p 16379 DEBUG POPULATE 20000 >/dev/null; redis-cli -p 16379 BGSAVE >/dev/null; sleep 1.5; redis-cli -p 16379 SHUTDOWN NOSAVE; sleep 0.5; redis-server --port 16379 --daemonize yes >/dev/null; sleep 1; redis-cli -p 16379 DBSIZE; redis-cli -p 16379 SHUTDOWN NOSAVE' }
    # python pty.fork (openpty + login_tty): child on /dev/pts/1, echo, exit status
    Invoke-Expect 's3-python-pty' 'child /dev/pts/1 True.*hello bob.* 3$' { & $wl run python:3.12-alpine python3 -c 'import pty,os,sys
pid,fd=pty.fork()
if pid==0:
    print(''child'', os.ttyname(0), os.getsid(0)==os.getpid()); print(''hello'', input()); sys.exit(3)
os.write(fd,b''bob\n''); out=b''''
while True:
    try: d=os.read(fd,1024)
    except OSError: break
    out+=d
print(repr(out), os.waitpid(pid,0)[1]>>8)' }
    # tmux server + client over AF_UNIX with a shell on a pty
    Invoke-Expect 's3-tmux' '^pane-42$' { & $wl run alpine:3.20 sh -c 'apk add -q tmux >/dev/null 2>&1; tmux new-session -d -s t -x 80 -y 24 sh; sleep 1; tmux send-keys -t t ''echo pane-$((6*7))'' Enter; sleep 1; tmux capture-pane -p -t t; tmux kill-server' }
    Invoke-Step 'pull-postgres' { & $wl pull postgres:16-alpine }
    # Stage 3 exit gate: initdb, postmaster, SQL over TCP + AF_UNIX, clean SIGTERM shutdown.
    # It waits up to 60 s for each: the last checkpoint takes as long as the disk needs (F168).
    Invoke-Expect 's3-postgres' '^42-500500-down$' { & $wl run postgres:16-alpine sh -c 'su postgres -c ''initdb -D /tmp/pg'' >/dev/null 2>&1; su postgres -c ''postgres -D /tmp/pg -c listen_addresses=127.0.0.1 -p 15432'' >>/tmp/pg.log 2>&1 & for i in $(seq 120); do pg_isready -qh 127.0.0.1 -p 15432 && break; sleep 0.5; done; a=$(psql -U postgres -h 127.0.0.1 -p 15432 -tAc ''select 40+2''); b=$(psql -U postgres -h /var/run/postgresql -p 15432 -tAc ''create table t(a int); insert into t select generate_series(1,1000); select sum(a) from t'' | tail -1); kill -TERM $(head -1 /tmp/pg/postmaster.pid); for i in $(seq 120); do pgrep postgres >/dev/null || break; sleep 0.5; done; echo waited $i half seconds for the end; grep -q ''system is shut down'' /tmp/pg.log && ! pgrep postgres >/dev/null && echo $a-$b-down || { echo a=$a b=$b; ps -o pid,ppid,stat,args; tail -n 25 /tmp/pg.log; false; }' }
    Invoke-Step 'pull-node' { & $wl pull node:22-alpine }
    Invoke-Step 'pull-rust' { & $wl pull rust:1-alpine }
    # /dev is a writable tmpfs-like dir with the synthetic device nodes overlaid
    Invoke-Expect 's3-dev-writable' '^ok-6-0$' { & $wl run alpine:3.20 sh -c 'touch /dev/foo && mkdir /dev/d && ln -s /proc/self/fd /dev/fd2 && mkfifo /dev/p && test -p /dev/p && ls /dev/fd2/ >/dev/null && ! touch /dev/null/x 2>/dev/null && ! ln -s x /dev/null 2>/dev/null && rm /dev/foo && mv /dev/p /dev/q && echo x > /dev/null && n=$(ls /dev | grep -cx -e null -e foo -e d -e fd2 -e q -e shm -e pts) && echo ok-$n-$(wc -c < /dev/null | tr -d '' '')' }
    Invoke-Expect 's3-dev-syslog' '^1$' { & $wl run alpine:3.20 sh -c 'syslogd -n -O /tmp/messages >/dev/null 2>&1 & sleep 1; logger hello-dev-log; sleep 1; grep -c hello-dev-log /tmp/messages' }
    Invoke-Expect 's3-node-hello' '^42 v22' { & $wl run node:22-alpine node -e 'console.log(6*7, process.version)' }
    Invoke-Expect 's3-node-http-loopback' '^got hi$' { & $wl run node:22-alpine node -e 'const h=require(`http`);const s=h.createServer((q,r)=>r.end(`hi`)).listen(0,()=>h.get(`http://127.0.0.1:`+s.address().port,r=>{r.on(`data`,d=>{console.log(`got `+d);s.close()})}))' }
    # netlink (S3-02): getifaddrs via RTM_GETLINK/GETADDR dumps
    # a large program is shown from the image file: mapped, written to, forked, debugged (D151)
    Invoke-Expect 's3-bigfile-fixture' '^bigfile OK$' { & $wl run -v "$PWD/target/fixtures:/fx" --entrypoint /fx/bigfile node:22-alpine /usr/local/bin/node }
    Invoke-Expect 's3-big-library' '^sum 385$' { & $wl run -v "$PWD/tests/fixtures:/t:ro" --entrypoint sh rust:1-alpine /t/biglib.sh }
    Invoke-Expect 's3-node-ifaces' '^lo 127\.0\.0\.1$' { & $wl run node:22-alpine node -e 'const o=require(`os`).networkInterfaces();console.log(`lo`,o.lo[0].address)' }
    # stdin redirected from a file is a pipe for the guest: watched with epoll, read without waiting
    Invoke-Expect 's3-node-stdin-file' '^from a file$' { cmd /c "`"$wl`" run -i node:22-alpine node - < tests\fixtures\stdin.js" }
    Invoke-Expect 's3-node-child' '^exit 4$' { & $wl run node:22-alpine node -e 'require(`child_process`).spawn(`sh`,[`-c`,`exit 4`]).on(`exit`,x=>console.log(`exit`,x))' }
    # host bind mounts (C4, -v HOST:GUEST[:ro]): the guest reads/writes/renames/unlinks in a host dir
    $bm = Join-Path $root '.harness/tmp/bind'
    if (-not (Test-Skip 's3-bind')) {
      if (Test-Path $bm) { Remove-Item -Recurse -Force $bm }
      New-Item -ItemType Directory -Force $bm | Out-Null
      Set-Content -Path (Join-Path $bm 'in.txt') -Value 'host-data' -Encoding ascii -NoNewline
    }
    Invoke-Expect 's3-bind-rw' '^host-data-1-ok$' { & $wl run -v ('{0}:/data' -f $bm) alpine:3.20 sh -c 'read x < /data/in.txt; echo guest-data > /data/out.txt; mkdir /data/d; echo y > /data/d/f; mv /data/d/f /data/d/g; mv /data/out.txt /data/out2.txt; echo more >> /data/out2.txt; n=$(ls -la /data | grep -c out2.txt); rm /data/d/g; rmdir /data/d; test ! -e /data/d && echo $x-$n-ok' }
    Invoke-Expect 's3-bind-host-check' '^host-ok$' { if (((Get-Content (Join-Path $bm 'out2.txt')) -join ',') -eq 'guest-data,more' -and -not (Test-Path (Join-Path $bm 'd')) -and -not (Test-Path (Join-Path $bm 'out.txt'))) { 'host-ok' } }
    # read-only mount: every mutation is EROFS; the host file is untouched
    Invoke-Expect 's3-bind-ro' 'touch: /ro/new: Read-only file system' { & $wl run -v ('{0}:/ro:ro' -f $bm) alpine:3.20 sh -c 'cat /ro/in.txt; touch /ro/new; echo z > /ro/in.txt; rm /ro/in.txt; mv /ro/in.txt /ro/x; true' }
    # forked child (multiprocessing) sees the mount; mmap of a bind-mounted file; unlink of an open file; EXDEV
    Invoke-Expect 's3-bind-fork-mmap' '^kid-XYZdef-3-exdev$' { & $wl run -v ('{0}:/data' -f $bm) python:3.12-slim python3 -c 'import multiprocessing as m,mmap,os; open(''/data/m.bin'',''wb'').write(b''abcdef''); p=m.Process(target=lambda: open(''/data/kid.txt'',''w'').write(''kid'')); p.start(); p.join(); f=open(''/data/m.bin'',''r+b''); mm=mmap.mmap(f.fileno(),0); mm[0:3]=b''XYZ''; mm.flush(); g=open(''/data/u.txt'',''w''); os.unlink(''/data/u.txt''); g.write(''abc''); g.flush(); print(open(''/data/kid.txt'').read()+''-''+mm[:6].decode()+''-''+str(os.fstat(g.fileno()).st_size)+''-''+(''exdev'' if ''ross'' in str(__import__(''subprocess'').run([''ln'',''/data/m.bin'',''/tmp/x''],capture_output=True).stderr) else ''no''))' }
    Invoke-Expect 's3-bind-host-check2' '^host-ok$' { if ((Get-Content (Join-Path $bm 'kid.txt')) -eq 'kid' -and (Get-Content (Join-Path $bm 'm.bin')) -eq 'XYZdef' -and -not (Test-Path (Join-Path $bm 'u.txt'))) { 'host-ok' } }
    # a --user container writes its volume (bind mounts report 0777 like Docker Desktop; C1 checks)
    # a mounted /etc/hosts is the user's file: read, never written
    Invoke-Expect 's3-bind-hosts' '^host-data host-data$' { [IO.File]::WriteAllText("$bm\hosts", 'host-data'); $o = & $wl run -v ("$bm\hosts:/etc/hosts") alpine:3.20 cat /etc/hosts; "$o $([IO.File]::ReadAllText("$bm\hosts"))" }
    Invoke-Expect 's3-bind-user' '^1000-hi-ok$' { & $wl run --user 1000 -v ('{0}:/data' -f $bm) alpine:3.20 sh -c 'echo hi > /data/uf && printf %s- $(id -u) $(cat /data/uf) && unlink /data/uf && echo ok' }
  }
  if ($Stage -ge 4) {
    # S4-01: resource limits via the container job object (--memory/--cpus/--pids-limit)
    Invoke-Expect 's4-cgroup-limits' '^134217728 5 50000 100000$' { & $wl run --memory=128m --pids-limit 5 --cpus 0.5 alpine:3.20 sh -c 'cd /sys/fs/cgroup; echo $(cat memory.max) $(cat pids.max) $(cat cpu.max)' }
    Invoke-Expect 's4-cgroup-unlimited' '^max max max 100000$' { & $wl run alpine:3.20 sh -c 'cd /sys/fs/cgroup; echo $(cat memory.max) $(cat pids.max) $(cat cpu.max)' }
    Invoke-Expect 's4-mem-limit' '^50ok MemoryError 9 9$' { & $wl run --memory=128m -v ('{0}:/t:ro' -f (Join-Path $root 'tests/fixtures')) python:3.12-alpine python3 /t/oom.py }
    Invoke-Expect 's4-pids-limit' "can't fork|Resource temporarily unavailable" { & $wl run --pids-limit 5 alpine:3.20 sh -c 'sh -c \"for i in 1 2 3 4 5 6 7 8; do sleep 2 & done; wait\"; true' }
    # cpu cap: informational only (timing-sensitive), never fails the gate
    Invoke-Step 's4-cpu-cap-info' { $t = Measure-Command { & $wl run --cpus 0.5 alpine:3.20 sh -c 'i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done' }; $t2 = Measure-Command { & $wl run alpine:3.20 sh -c 'i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done' }; "cpus=0.5: {0:n1}s unlimited: {1:n1}s" -f $t.TotalSeconds, $t2.TotalSeconds }
    # orphan-free kill: killing the top-level winlinux.exe takes the whole container with it
    # tmpfs size= and --storage-opt: ENOSPC at the limit, df shows it
    Invoke-Expect 's4-tmpfs-fixture' '^tmpfs OK$' { & $wl run --tmpfs /q:size=1m --host-elf target/fixtures/tmpfs alpine:3.20 }
    Invoke-Expect 's4-storage-opt' '^full 8 0$' { & $wl run --storage-opt size=8m alpine:3.20 sh -c 'cat /dev/zero > /x; echo full $(df -m / | tail -1 | tr -s '' '' | cut -d '' '' -f 2,4)' }
    Invoke-Expect 's4-orphan-kill' '^orphans-0 ' {
      # The pids inside are those of Windows. (Asking WMI for the children, Win32_Process, makes
      # Windows open every process to read its memory, lsass.exe too: scanners report that.)
      $out = '.harness/tmp/orphans.txt'
      New-Item -ItemType Directory -Force .harness/tmp | Out-Null
      $p = Start-Process -FilePath $wl -ArgumentList @('run', 'alpine:3.20', 'sh', '-c', '"for i in $(seq 10); do sleep 100 & echo $!; done; sleep 100"') -PassThru -WindowStyle Hidden -RedirectStandardOutput $out
      $kids = @()
      for ($i = 0; $i -lt 100 -and $kids.Count -lt 10; $i++) {
        Start-Sleep -Milliseconds 200
        $kids = @(Get-Content $out -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
        $kids = @(Get-Process -Id $kids -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'winlinux*' } | ForEach-Object { $_.Id })
      }
      if ($kids.Count -lt 10) { "FAIL only $($kids.Count) descendants"; return }
      $sw = [Diagnostics.Stopwatch]::StartNew()
      Stop-Process -Id $p.Id -Force
      while ($sw.ElapsedMilliseconds -lt 5000 -and @(Get-Process -Id $kids -ErrorAction SilentlyContinue).Count) { Start-Sleep -Milliseconds 10 }
      $left = @(Get-Process -Id $kids -ErrorAction SilentlyContinue).Count
      "orphans-$left after $($sw.ElapsedMilliseconds)ms of $($kids.Count) descendants"
      if ($left -gt 0) { Get-Process -Id $kids -ErrorAction SilentlyContinue | Stop-Process -Force }
    }
  }
  # the real docker CLI (Linux, runs inside winlinux) drives the daemon below
  if ($Stage -ge 5) { Invoke-Step 'pull-docker-cli' { & $wl pull docker:cli } }
  if ($Stage -ge 5 -and -not (Test-Skip 's5-') -and (-not $env:GATE_ONLY -or $env:GATE_ONLY -like '*s5-*')) {
    # S5-01: Docker Engine API daemon. Integration tests (ephemeral port, own state dir) + curl on a real port.
    # cargo does not rebuild target/debug/winlinux.exe for this package's tests: use the gate's build
    $env:WINLINUX_EXE = $wl
    Invoke-Step 's5-dockerd-tests' { cargo test -p docker-api -- --ignored --test-threads=2 }
    Invoke-Step 's5-containerd-tests' { cargo test -p containerd-shim -- --ignored }
    $dd = Join-Path $root 'target/release/winlinux-dockerd.exe'
    $dp = Start-Process -FilePath $dd -ArgumentList '--host', 'tcp://127.0.0.1:23750', '--pipe', 'wl_gate', '--state-dir', '.harness/tmp/dockerd-gate' -PassThru -WindowStyle Hidden
    try {
      Invoke-Expect 's5-curl-version' '"ApiVersion":"1.45"' { curl.exe -s --retry 20 --retry-delay 1 --retry-connrefused http://127.0.0.1:23750/v1.45/version }
      # PS 5.1 strips embedded double quotes from native args: send the JSON from a file
      $body = Join-Path $root '.harness/tmp/s5-create.json'
      New-Item -ItemType Directory -Force .harness/tmp | Out-Null # with GATE_ONLY nobody else made it
      Set-Content -Path $body -Encoding ascii -Value '{"Image":"alpine:3.20","Cmd":["echo","curl-hi"]}'
      $cid = (curl.exe -s --retry 20 --retry-delay 1 --retry-connrefused -X POST -H 'Content-Type: application/json' --data-binary "@$body" http://127.0.0.1:23750/containers/create | ConvertFrom-Json).Id
      Invoke-Expect 's5-curl-run' 'curl-hi' { curl.exe -s -X POST "http://127.0.0.1:23750/containers/$cid/start"; curl.exe -s -X POST "http://127.0.0.1:23750/containers/$cid/wait"; curl.exe -s "http://127.0.0.1:23750/containers/$cid/logs?stdout=1" | Out-String }
      curl.exe -s -X DELETE "http://127.0.0.1:23750/containers/$cid?force=1" | Out-Null
      # Real docker CLI (docker:cli image) against the daemon: run/exec/cp/volume/network/events and compose
      function Dk { & $wl run -e DOCKER_HOST=tcp://127.0.0.1:23750 docker:cli docker @args }
      Invoke-Expect 's5-cli-version' '^linux$' { Dk version --format '{{.Server.Os}}' }
      Invoke-Expect 's5-cli-run' '^cli-hi$' { Dk run --rm alpine:3.20 echo cli-hi }
      Invoke-Expect 's5-cli-exec' '^cli-exec$' {
        Dk run -d --name gate1 -l gate=1 alpine:3.20 sleep 60
        Dk exec gate1 echo cli-exec
      }
      Invoke-Expect 's5-cli-exec-exitcode' '^exit-3$' {
        Dk exec gate1 sh -c 'exit 3'; $c = $LASTEXITCODE; $global:LASTEXITCODE = 0; "exit-$c"
      }
      Invoke-Expect 's5-cli-ps-top-cp' '^gate1 Up' {
        Dk ps --filter label=gate=1 --format '{{.Names}} {{.Status}}'
        Dk top gate1
        Dk cp gate1:/etc/hostname - | Out-Null
        Dk rm -f gate1
      }
      Invoke-Expect 's5-cli-volume-network' '^persisted$' {
        Dk network create gatenet; Dk volume create gatevol
        Dk run --rm -v gatevol:/d --network gatenet alpine:3.20 sh -c 'echo persisted > /d/f'
        Dk run --rm -v gatevol:/d alpine:3.20 cat /d/f
        Dk network ls --filter name=gatenet --format '{{.Name}}'; Dk volume ls -q
        Dk network rm gatenet; Dk volume rm gatevol
      }
      # initdb chowns and chmods its data directory; the rows outlive the container
      Invoke-Expect 's5-cli-volume-postgres' '^sum-5050$' {
        Dk rm -f gatepg 2>$null; Dk volume rm -f gatepg 2>$null
        $up = 'for i in $(seq 240); do pg_isready -qh 127.0.0.1 -U postgres && break; sleep 0.5; done;'
        foreach ($sql in 'create table t as select generate_series(1,100) n', 'select $$sum-$$||sum(n) from t') {
          Dk run -d --name gatepg -e POSTGRES_PASSWORD=x -v gatepg:/var/lib/postgresql/data postgres:16-alpine | Out-Null
          Dk exec gatepg sh -c "$up psql -U postgres -Atc '$sql'"
          Dk stop gatepg | Out-Null; Dk rm gatepg | Out-Null
        }
        Dk volume rm gatepg | Out-Null
      }
      Invoke-Expect 's5-cli-events' 'container start gate2' {
        $since = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 1
        Dk run --rm --name gate2 alpine:3.20 true
        $until = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 1
        Dk events --since $since --until $until --filter event=start --format '{{.Type}} {{.Action}} {{.Actor.Attributes.name}}'
      }
      $bd = Join-Path $root '.harness/tmp/s5-build'
      New-Item -ItemType Directory -Force (Join-Path $bd 'sub') | Out-Null
      Set-Content -Path (Join-Path $bd 'sub/a.txt') -Encoding ascii -NoNewline -Value 'ctx'
      Set-Content -Path (Join-Path $bd 'Dockerfile') -Encoding ascii -Value @'
FROM alpine:3.20 AS one
ARG WHO
WORKDIR /w
COPY sub .
RUN adduser -D app && echo "$WHO-$(cat a.txt)" > out && chown app out
FROM alpine:3.20
COPY --from=one --chown=nobody /w/out /out
USER nobody
CMD ["sh", "-c", "echo $(cat /out)-$(stat -c %U /out)-$(id -un)"]
'@
      # classic build, run, save, remove, load, run again
      Invoke-Expect 's5-cli-build-save-load' '^me-ctx-nobody-nobody\+me-ctx-nobody-nobody$' {
        function Db { & $wl run -v "${bd}:/work" -w /work -e DOCKER_BUILDKIT=0 -e DOCKER_HOST=tcp://127.0.0.1:23750 docker:cli docker @args }
        Db build -t gatebuild --build-arg WHO=me . | Out-Null
        $before = Db run --rm gatebuild
        Db save -o /work/image.tar gatebuild
        Db rmi gatebuild | Out-Null
        Db load -i /work/image.tar | Out-Null
        "$before+$(Db run --rm gatebuild)"
        Db rmi gatebuild | Out-Null
      }
      # what `docker build` does by default (buildx, BuildKit's protocol): secret, .dockerignore,
      # a Dockerfile on stdin, exit code of a failed step
      Set-Content -Path (Join-Path $bd '.dockerignore') -Encoding ascii -Value '*.tar'
      Set-Content -Path (Join-Path $bd 'bk.sh') -Encoding ascii -NoNewline -Value ((@'
set -e
printf 'FROM alpine:3.20\nWORKDIR /w\nCOPY . .\nRUN --mount=type=secret,id=s echo $(cat sub/a.txt)-$(cat /run/secrets/s)-$(ls | grep -c tar) > out\nCMD cat out\n' > /tmp/D
echo tok > /tmp/s; touch no.tar
docker build -q --no-cache -t gatebk --secret id=s,src=/tmp/s -f - . < /tmp/D
docker run --rm gatebk
docker rmi gatebk > /dev/null
printf 'FROM alpine:3.20\nRUN exit 7\n' | docker build - > /tmp/log 2>&1 || echo failed-$(grep -c 'non-zero code: 7' /tmp/log)
'@) -replace "`r")
      Invoke-Expect 's5-cli-buildkit' '^ctx-tok-0 failed-[1-9]' {
        $o = & $wl run -v "${bd}:/work" -w /work -e DOCKER_HOST=tcp://127.0.0.1:23750 docker:cli sh /work/bk.sh
        "$($o[-2]) $($o[-1])"
      }
      $cd = Join-Path $root '.harness/tmp/s5-compose'
      New-Item -ItemType Directory -Force $cd | Out-Null
      Set-Content -Path (Join-Path $cd 'compose.yaml') -Encoding ascii -Value @'
name: s5c
services:
  web:
    image: nginx:alpine
    ports: ["28095:80"]
    networks: {default: {aliases: [site]}}
  db:
    image: alpine:3.20
    command: sh -c 'echo db-up; sleep 600'
    volumes: ["data:/data"]
volumes: {data: {}}
'@
      function Dc { & $wl run -v "${cd}:/work" -w /work -e DOCKER_HOST=tcp://127.0.0.1:23750 docker:cli docker compose @args }
      Invoke-Expect 's5-cli-compose-up' 'db-up' { Dc up -d; Dc ps --format '{{.Service}} {{.State}}'; Dc exec db true; for ($i = 0; $i -lt 30 -and -not ($l = Dc logs db); $i++) { Start-Sleep 1 }; $l }
      # service name + alias via the embedded DNS, the published port, a port already taken
      Invoke-Expect 's5-cli-compose-net' '^net-1-1-1-1$' {
        $r = Dc exec db sh -c 'for i in $(seq 60); do wget -qO- http://web/ > /dev/null 2>&1 && break; sleep 1; done; for h in web site; do wget -qO- http://$h/ | grep -c .title.Welcome; done'
        $p = @(curl.exe -s --retry 10 --retry-connrefused http://127.0.0.1:28095/ | Select-String '<title>Welcome').Count
        $t = @(Dk run --rm -p 28095:80 alpine:3.20 true 2>&1 | Select-String 'already allocated').Count
        $global:LASTEXITCODE = 0
        "net-$($r -join '-')-$p-$t"
      }
      Invoke-Expect 's5-cli-compose-exec-down' '^compose-exec$' { Dc exec web echo compose-exec; Dc down -v }
    } finally { Stop-Process -Id $dp.Id -Force -ErrorAction SilentlyContinue }
  }
}
# linux/arm64: the interpreter (engine-cpu/src/a64)
if ($Stage -ge 6) {
  Invoke-Step 'pull-alpine-arm64' { & $wl pull --platform linux/arm64 alpine:3.20 }
  Invoke-Expect 's6-arm64-uname' '^aarch64$' { & $wl run --platform linux/arm64 alpine:3.20 uname -m }
  Invoke-Expect 's6-arm64-fork-pipe' '^9$' { & $wl run --platform linux/arm64 alpine:3.20 sh -c 'for i in $(seq 9); do (echo $i | sort) & done | wc -l' }
  # every fixture whose answer from real arm64 Linux is stored (tests/truth/fixtures-arm64)
  $want = @{ signals = 7; threads = 5 }; $opt = @{ inet = $tos; tmpfs = '--tmpfs', '/q:size=1m' }
  foreach ($f in (Get-ChildItem tests/truth/fixtures-arm64).Name) {
    $o = @($opt[$f] | Where-Object { $_ })
    $pat = if ($f -eq 'hello') { '^sum=4999950000$' } else { "^$f OK$" }
    # the exit code must be the fixture's own
    Invoke-Expect "s6-arm64-$f-fixture" $pat { & $wl run --platform linux/arm64 @o --host-elf target/fixtures-arm64/$f alpine:3.20; $global:LASTEXITCODE = [int]($LASTEXITCODE -ne [int]$want[$f]) }
  }
}
if ($script:failed) { Write-Host "$($script:failed.Count) failed: $($script:failed)"; exit 1 }
Write-Host $(if ($Shard) { "shard $Shard ok" } else { 'ALL GREEN' })
