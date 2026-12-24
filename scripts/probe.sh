#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe
timeout 200 $new pull alpine:3.20 > /dev/null 2>&1

one() { # label, time limit, command
  local n=$1 s=$2 t=$SECONDS rc; shift 2
  timeout $s "$@" > t.txt 2>&1; rc=$?
  echo "## $n: rc $rc, $((SECONDS - t)) s $(tr -d '\r' < t.txt | grep -A3 panicked | tr '\n' ' ' | cut -c1-400)"
}
fixture() { # name, rounds
  local bad=0
  for i in $(seq $2); do
    timeout 60 $new run --host-elf target/fixtures/$1 alpine:3.20 > t.txt 2>&1 && continue
    bad=$((bad + 1)); echo "## $1: $(tr -d '\r' < t.txt | grep -A3 panicked | tr '\n' ' ' | cut -c1-300)"
  done
  echo "## $1: $bad of $2 rounds failed"
}

powershell -NoProfile -File scripts/build-fixtures.ps1 2>&1 | tail -3
timeout 900 cargo test --no-run -p engine-cpu 2>&1 | tail -3
one "interrupts, quiet" 120 cargo test -p engine-cpu --test cpu_tests interrupt
fixture ptrace 15
busy=
for i in 1 2 3 4 5 6; do (while :; do :; done) & busy="$busy $!"; done
one "interrupts, six busy loops" 120 cargo test -p engine-cpu --test cpu_tests interrupt
fixture ptrace 10
kill $busy
