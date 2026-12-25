#!/bin/bash
# Finds races: runs all fixtures N times (default 10), four at once, prints those that fail.
#   scripts/debug/stress.sh [N] [FIXTURE...]
cd "$(dirname "$0")/../.." || exit 1
export MSYS_NO_PATHCONV=1
n=${1:-10}; shift
# tmpfs needs options; epoll measures times and wants a quiet machine
all=$(ls tests/fixtures | sed 's/\.rs$//' | grep -vE '^(hello|sys_basic|epoll|tmpfs)$')
one() { n=$1; o=$(timeout 90 target/release/winlinux.exe run --security-opt seccomp=unconfined --host-elf target/fixtures/$n alpine:3.20 2>&1); echo "$o" | grep -q "^$n OK" || { echo "== $n"; echo "$o" | grep -v "^note" | tail -4; }; }
export -f one
for i in $(seq "$n"); do printf '%s\n' ${@:-$all}; done | xargs -P 4 -I{} bash -c 'one {}'
