#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== the debugger without rights to memory (D161): faults on small and used-up stacks"
new=$PWD/target/release/winlinux.exe
timeout 200 $new pull alpine:3.20 > /dev/null 2>&1
powershell -NoProfile -File scripts/build-fixtures.ps1 2>&1 | tail -1
fixture() { # exe, name, rounds
  local bad=0 t=$SECONDS
  for i in $(seq $3); do
    timeout 60 $1 run --host-elf target/fixtures/$2 alpine:3.20 > t.txt 2>&1 && continue
    bad=$((bad + 1)); echo "## $2: rc $? $(tr -d '\r' < t.txt | tail -4 | tr '\n' ' ' | cut -c1-300)"
  done
  echo "## $(basename $1) $2: $bad of $3 rounds failed, $((SECONDS - t)) s"
}
fixture $new gostack 10; fixture $new overflow 10; fixture $new sigerrs 3
WINLINUX_NO_DEBUGGER=1 fixture $new overflow 1
busy=
for i in 1 2 3 4 5 6; do (while :; do :; done) & busy="$busy $!"; done
fixture $new gostack 15; fixture $new overflow 15
kill $busy
