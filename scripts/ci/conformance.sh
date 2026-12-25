#!/bin/bash
# Runs the tests of a conformance image (tests/conformance/*.Dockerfile), each in its own container.
#   scripts/ci/conformance.sh OUT IMAGE [LIST]
# RUN: the command that starts a container (default: winlinux run, seccomp unconfined as the
# reference runs). J: how many at once.
# SHARD=I/N: run only every N-th test, starting at I (from 0).
# LIST: run only the tests that it says PASS (the result of a run on real Linux).
# Writes OUT/results.txt (NAME PASS|SKIP|FAIL|HANG) and one log per test that did not pass.
export MSYS_NO_PATHCONV=1
export RUN=${RUN:-target/release/winlinux.exe run --security-opt seccomp=unconfined} OUT=$1 IMAGE=$2
mkdir -p "$OUT/log"

one() {
  read -r name cmd <<<"$1"
  # `timeout` inside ends the test (under a shell: nobody can kill a container's pid 1),
  # the one outside a container that hangs
  timeout -k 5 120 $RUN "$IMAGE" sh -c 'timeout -s KILL 60 sh -c "$1"; exit $?' _ "$cmd" >"$OUT/log/$name" 2>&1 </dev/null
  rc=$?
  case $rc in
    0) r=PASS; rm -f "$OUT/log/$name" ;;
    32) r=SKIP ;; # LTP's TCONF
    124 | 137) r=HANG ;;
    *) r=FAIL ;;
  esac
  echo "$name $r"
}
export -f one

$RUN "$IMAGE" cat /opt/ltp/runtest/syscalls | tr -d '\r' | grep -vE '^(#|$)' |
  if [ -n "$3" ]; then awk 'NR == FNR { if ($2 == "PASS") p[$1]; next } $1 in p' <(tr -d '\r' <"$3") -; else cat; fi |
  awk -v s="${SHARD:-0/1}" 'BEGIN { split(s, a, "/") } (NR - 1) % a[2] == a[1]' |
  xargs -d '\n' -P "${J:-4}" -I{} bash -c 'one "$1"' _ {} | sort >"$OUT/results.txt"
awk '{ n[$2]++ } END { for (r in n) printf "%s %d  ", r, n[r]; print "" }' "$OUT/results.txt"
[ -s "$OUT/results.txt" ]
