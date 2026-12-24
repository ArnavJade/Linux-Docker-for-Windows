#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe
export WINLINUX_EXE=$(cygpath -w $new)
timeout 200 $new pull alpine:3.20 > /dev/null 2>&1

one() { # label, time limit, command
  local n=$1 s=$2 t=$SECONDS rc; shift 2
  timeout $s "$@" > t.txt 2>&1; rc=$?
  echo "## $n: rc $rc, $((SECONDS - t)) s $(tr -d '\r' < t.txt | grep -A3 panicked | tr '\n' ' ' | cut -c1-300)"
  [ $rc = 0 ] || tr -d '\r' < t.txt | tail -40 | cut -c1-500
}
clean() { for p in winlinux-dockerd winlinux; do taskkill /F /IM $p.exe > /dev/null 2>&1; done; }

echo "== image layers without locks: do the tests of dockerd still stop each other?"
timeout 900 cargo test --no-run -p docker-api 2>&1 | tail -3
for i in 1 2 3 4 5; do
  one "pause + restart" 200 cargo test -p docker-api --test api -- --ignored --test-threads=2 pause_freezes restart_polic
  clean
done
one "all of dockerd" 400 cargo test -p docker-api --test api -- --ignored --test-threads=2
clean

echo "== interrupts of a busy thread, next to six busy loops"
cargo test --no-run -p engine-cpu 2>&1 | tail -3
busy=
for i in 1 2 3 4 5 6; do (while :; do :; done) & busy="$busy $!"; done
for i in 1 2 3; do one "fs stub" 120 cargo test -p engine-cpu --test cpu_tests interrupt_never; done
kill $busy

echo "== the test of the locks: passes now, must fail with redb's own"
one "layer without locks" 300 cargo test -p engine-vfs --test overlay_tests image_layers
sed -i 's/Unchanging(FileBackend::new(std::fs::File::open(path)?))/FileBackend::new(std::fs::File::open(path)?)/' crates/engine-vfs/src/layer.rs
one "layer with locks" 300 cargo test -p engine-vfs --test overlay_tests image_layers
