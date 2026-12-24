#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe old=$PWD/old/winlinux.exe
timeout 120 $new pull alpine:3.20 > /dev/null 2>&1

echo "== which part of the unix fixture takes 56 s in one run and 6 s in another?"
rustup target add x86_64-unknown-linux-musl > /dev/null 2>&1
# each part of main says how long it took
sed -i '/^fn main/,$ s/^    \([a-z_]*\)();$/    let t = std::time::Instant::now(); \1(); eprintln!("PART {} \1", t.elapsed().as_millis());/' tests/fixtures/unix.rs
powershell -NoProfile -File scripts/build-fixtures.ps1 > build.txt 2>&1 || tail -5 build.txt
one() { # exe, label, more arguments
  local t=${EPOCHREALTIME/./} exe=$1 n=$2 rc; shift 2
  timeout 200 $exe run "$@" --host-elf target/fixtures/unix alpine:3.20 > t.txt 2>&1; rc=$?
  t=$(((${EPOCHREALTIME/./} - t) / 1000))
  echo "## $n: rc $rc, $t ms: $(tr -d '\r' < t.txt | awk '/^PART/ && $2 > 400 {printf "%s %s, ", $3, $2}') $(grep panicked t.txt)"
}
for i in 1 2 3 4 5; do one $new new; one $old old; done
export WINLINUX_NO_DEBUGGER=1
for i in 1 2 3; do one $new "new, no debugger"; done
