#!/bin/bash
# What a new process costs, in two builds by turns on the same machine: scripts/ci/bench.sh OLD.exe NEW.exe
# Microseconds for one (least of 5 rounds): a fork, a program, a pipe with a program, a fork of a
# process with 300 MB. Pull debian:bookworm-slim and python:3.12-slim first.
export MSYS_NO_PATHCONV=1
small='us() { local a=${EPOCHREALTIME/./} i; for ((i = 0; i < $1; i++)); do eval "$2"; done; echo -n "$(((${EPOCHREALTIME/./} - a) / $1)) "; }
us 5 "( : )" > /dev/null; us 40 "( : )"; us 40 /bin/true; us 20 "echo x | grep x > /dev/null"'
big='import os,time
b=bytearray(os.urandom(1<<20))*300; r=[]
for _ in range(5):
    t=time.time(); p=os.fork()
    if p==0: os._exit(b[-1]!=b[(1<<20)-1])
    assert os.waitpid(p,0)[1]==0; r.append(time.time()-t)
print(int(min(r)*1e6))'
declare -A best
for round in 1 2 3 4 5; do
  for exe; do
    n=0
    for v in $("$exe" run debian:bookworm-slim bash -c "$small") $("$exe" run python:3.12-slim python3 -c "$big"); do
      v=${v//[^0-9]/}; k="$exe $((n++))"
      [ -n "$v" ] && [ "$v" -lt "${best[$k]:-999999999}" ] && best[$k]=$v
    done
  done
done
for exe; do echo "$exe: fork ${best[$exe 0]} program ${best[$exe 1]} pipe ${best[$exe 2]} fork with 300 MB ${best[$exe 3]}"; done
