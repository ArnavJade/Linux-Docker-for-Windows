#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
new=$PWD/target/release/winlinux.exe old=$PWD/old/winlinux.exe
for i in alpine:3.20 python:3.12-slim; do $new pull $i > /dev/null 2>&1; done
now() { echo $((${EPOCHREALTIME/./} / 1000)); }

echo "== 1. does exec(2) in 'winlinux exec' end the session at once? (containers, e2e.rs)"
for exe in $new $old; do
  n=$(basename $(dirname $exe)); timeout 600 $exe run --keep --cid p$n alpine:3.20 sh -c 'while :; do sleep 0.1; done' < /dev/null > /dev/null 2>&1 & c=$!
  sleep 3
  for what in 'exec sleep 1' 'sleep 1' 'sleep 1; exit 5'; do for to in null pipe; do
    r=
    for k in 1 2 3 4 5 6; do
      t=$(now)
      if [ $to = null ]; then timeout 20 $exe exec -e PATH=/bin:/usr/bin -w / p$n sh -c "$what" < /dev/null > /dev/null 2> err.txt; rc=$?
      else echo | timeout 20 $exe exec -e PATH=/bin:/usr/bin -w / p$n sh -c "$what" 2> err.txt | cat; rc=${PIPESTATUS[1]}; fi
      r+=" $rc/$(($(now) - t))ms"; head -2 err.txt
    done
    echo "## exec $n [$what] $to:$r"
  done; done
  taskkill /F /PID $(cat /proc/$c/winpid) /T > /dev/null 2>&1; sleep 1
done

echo "== 2. does a container that ends at once always end? (restart_policy, api.rs)"
one() { local t=$(now); timeout 20 $1 run alpine:3.20 sh -c 'exit 3' < /dev/null > /dev/null 2>&1; echo "$?/$(($(now) - t))"; }
export -f one now
for exe in $new $old $new $old; do
  seq 60 | xargs -P 4 -I{} bash -c "one $exe" | tr '\n' ' ' > r.txt
  echo "## ends $(basename $(dirname $exe)): $(tr ' ' '\n' < r.txt | grep . | cut -d/ -f1 | sort | uniq -c | tr -s ' \n' ' ') slowest $(tr ' ' '\n' < r.txt | grep . | cut -d/ -f2 | sort -n | tail -1) ms"
done

echo "== 3. the three tests"
timeout 600 cargo test --no-run -p docker-api -p containerd-shim 2>&1 | tail -3
for exe in $new $old $new $old; do
  export WINLINUX_EXE=$(cygpath -w $exe); n=$(basename $(dirname $exe))
  for t in "docker-api --test api|restart_policy_health" "docker-api --test api|pause_freezes" "containerd-shim --test e2e|containers"; do
    timeout 150 cargo test -p ${t%|*} -- --ignored ${t#*|} > t.txt 2>&1; rc=$?
    echo "## $n ${t#*|}: $rc $(grep -A2 panicked t.txt | tr '\n' ' ' | cut -c1-200)"
    grep -v '^ *Compiling' t.txt | tail -40 | cut -c1-600
    taskkill /F /IM containerd-shim-winlinux-v1.exe > /dev/null 2>&1; taskkill /F /IM winlinux-dockerd.exe > /dev/null 2>&1
  done
done

echo "== 4. IP_TOS on this Windows, by option and by control message"
timeout 60 $new run python:3.12-slim python3 -c '
import socket as s
a=s.socket(2,2); a.bind(("127.0.0.1",0)); a.setsockopt(0,13,1); a.settimeout(3)
b=s.socket(2,2); b.connect(a.getsockname()); b.send(b"x"); r=[a.recvmsg(9,99)[1]]
b.sendmsg([b"y"],[(0,1,bytes([16,0,0,0]))]); r.append(a.recvmsg(9,99)[1])
b.setsockopt(0,1,16); b.send(b"z"); r.append(a.recvmsg(9,99)[1]); print("##",r)'
powershell -NoProfile -c "'## ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' ' + [Environment]::OSVersion.Version"
