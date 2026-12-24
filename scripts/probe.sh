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
old=$PWD/old/winlinux.exe
cp $new before.exe # built again below, with the debugger at normal priority
sed -i 's/unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) };//' crates/engine-vfs/src/faults.rs
cargo build --release -p cli-runner 2>&1 | grep -E "^error" -A6
mv $new normal.exe; mv before.exe $new
fixture $new gostack 20; fixture $new threads 5
busy=
for i in 1 2 3 4 5 6; do (while :; do :; done) & busy="$busy $!"; done
for i in 1 2 3; do for e in $old $PWD/normal.exe $new; do fixture $e gostack 1; fixture $e threads 2; done; done
kill $busy
