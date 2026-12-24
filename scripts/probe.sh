#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe old=$PWD/old/winlinux.exe
for i in alpine:3.20 python:3.12-slim; do timeout 120 $new pull $i > /dev/null 2>&1; done

echo "== how do the sessions of containers (e2e.rs) end; does a stop signal arrive once the trap is set?"
timeout 900 cargo test --no-run -p docker-api -p containerd-shim 2>&1 | tail -3
for exe in $new $new $new $old $new $new; do
  export WINLINUX_EXE=$(cygpath -w $exe); n=$(basename $(dirname $exe))
  for t in "containerd-shim --test e2e|containers" "docker-api --test api|restart_policy_health"; do
    timeout 150 cargo test -p ${t%|*} -- --ignored ${t#*|} > t.txt 2>&1; rc=$?
    echo "## $n ${t#*|}: $rc $(grep -A3 panicked t.txt | tr '\n' ' ' | cut -c1-260)"
    grep -v '^ *Compiling' t.txt | tail -30 | cut -c1-600
    taskkill /F /IM containerd-shim-winlinux-v1.exe > /dev/null 2>&1; taskkill /F /IM winlinux-dockerd.exe > /dev/null 2>&1
  done
done

echo "== where the time of the unix fixture goes (84.9 s once)"
rustup target add x86_64-unknown-linux-musl > /dev/null 2>&1
powershell -NoProfile -File scripts/build-fixtures.ps1 > build.txt 2>&1 || tail -5 build.txt
for exe in $new $old; do for f in unix inet restart futex_ops; do
  t=${EPOCHREALTIME/./}
  timeout 200 $exe run -e HOST_WITHOUT_TOS=1 --host-elf target/fixtures/$f alpine:3.20 > t.txt 2>&1
  echo "## $(basename $(dirname $exe)) $f: $? in $(((${EPOCHREALTIME/./} - t) / 1000)) ms: $(tail -2 t.txt | tr '\n' ' ' | cut -c1-200)"
done; done
