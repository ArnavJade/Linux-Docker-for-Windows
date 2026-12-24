#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe
export WINLINUX_EXE=$(cygpath -w $new)
timeout 200 $new pull alpine:3.20 > /dev/null 2>&1
ls "/c/Program Files (x86)/Windows Kits/10/Debuggers/x64/cdb.exe"

echo "== three tests of dockerd fail in the gate, where they run side by side, and pass alone"
timeout 900 cargo test --no-run -p docker-api 2>&1 | tail -3
one() { # label, seconds until the stacks are taken, arguments
  local n=$1 s=$2 rc t=$SECONDS; shift 2
  timeout 200 cargo test -p docker-api --test api -- --ignored --test-threads=2 "$@" > t.txt 2>&1 &
  local p=$!
  while kill -0 $p 2> /dev/null && [ $((SECONDS - t)) -lt $s ]; do sleep 1; done
  if kill -0 $p 2> /dev/null; then
    echo "===== stacks, $n after $((SECONDS - t)) s"
    timeout 300 python scripts/stacks.py $new 2>&1 | head -1500
  fi
  wait $p; rc=$?
  echo "## $n: rc $rc, $((SECONDS - t)) s $(tr -d '\r' < t.txt | grep -A3 panicked | tr '\n' ' ' | cut -c1-300)"
  tr -d '\r' < t.txt | grep '^test ' | cut -c1-200
  taskkill /F /IM winlinux-dockerd.exe > /dev/null 2>&1
  taskkill /F /IM winlinux.exe > /dev/null 2>&1
}
one "pause + restart" 35 pause_freezes restart_polic
one "pause + restart" 35 pause_freezes restart_polic
one "oom to seccomp" 60 oom_killed pause_freezes ping_version pull_present push_and restart_polic seccomp
