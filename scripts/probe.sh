#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe
export WINLINUX_EXE=$(cygpath -w $new)
for i in alpine:3.20 postgres:16-alpine; do timeout 200 $new pull $i > /dev/null 2>&1; done

echo "== tests that failed in the gate, next to six busy loops"
timeout 900 cargo test --no-run -p docker-api -p engine-cpu 2>&1 | tail -3
busy=
for i in 1 2 3 4 5 6; do (while :; do :; done) & busy="$busy $!"; done
one() { # label, time limit, command
  local n=$1 s=$2 t=${EPOCHREALTIME/./} rc; shift 2
  timeout $s "$@" > t.txt 2>&1; rc=$?
  t=$(((${EPOCHREALTIME/./} - t) / 1000))
  echo "## $n: rc $rc, $t ms $(tr -d '\r' < t.txt | grep -A3 panicked | tr '\n' ' ' | cut -c1-420)"
  [ $rc = 0 ] || tr -d '\r' < t.txt | tail -40 | cut -c1-700
}
for i in 1 2 3; do
  one "fs stub" 120 cargo test -p engine-cpu --test cpu_tests interrupt_never
  for t in restart_policies_after restart_policy_health pause_freezes; do
    one $t 200 cargo test -p docker-api --test api -- --ignored $t
    taskkill /F /IM winlinux-dockerd.exe > /dev/null 2>&1
    taskkill /F /IM winlinux.exe > /dev/null 2>&1
  done
done
# until a server in postgres' image answers; it had 30 s
one "postgres start" 200 $new run -e POSTGRES_PASSWORD=x postgres:16-alpine sh -c 'date +%s; docker-entrypoint.sh postgres & until pg_isready -qh 127.0.0.1 -U postgres; do sleep 0.5; done; date +%s; kill $!; wait'
grep -aE '^[0-9]{10}' t.txt | tr -d '\r' | tr '\n' ' ' | sed 's/^/## postgres from to: /'; echo
kill $busy
