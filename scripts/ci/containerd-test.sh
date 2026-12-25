#!/bin/bash
# Runs containers through containerd with our plugins, as docs/containerd.md sets it up.
# For CI, which needs no login to read annotations: failures go there, with the logs.
#   scripts/ci/containerd-test.sh CONTAINERD_BIN_DIR WINLINUX_BIN_DIR
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' # /bin/echo is not C:\Program Files\Git\bin\echo
export PATH="$(cd "$1" && pwd):$(cd "$2" && pwd):$PATH"
dir=$PWD/ctrd-test
mkdir -p "$dir" && cd "$dir" || exit 1
win=$(pwd -W)

say() { # LEVEL TITLE, text on stdin (an annotation holds 4 KB)
  echo "::$1 title=$2::$(tail -c 3600 | sed 's/%/%25/g; s/\r//g; s/\x1b\[[0-9;]*m//g' | awk '{printf "%s%%0A", $0}')"
}

cat >config.toml <<EOF
version = 3
root = '$win/root'
state = '$win/state'
[proxy_plugins.winlinux]
  type = 'snapshot'
  address = '\\\\.\\pipe\\winlinux@snapshotter'
[proxy_plugins.winlinux-diff]
  type = 'diff'
  address = '\\\\.\\pipe\\winlinux@snapshotter'
[plugins.'io.containerd.service.v1.diff-service']
  default = ['winlinux-diff', 'windows', 'windows-lcow']
[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
  platform = 'linux/amd64'
  snapshotter = 'winlinux'
  differ = 'winlinux-diff'
EOF
winlinux-snapshotter --root "$win/winlinux" --content "$win/root/io.containerd.content.v1.content" >snapshotter.log 2>&1 &
containerd --config config.toml --log-level debug >containerd.log 2>&1 &
for _ in $(seq 60); do ctr version >version.txt 2>&1 && break; sleep 1; done

fails=0
check() { # NAME WANTED-CODE WANTED-OUTPUT COMMAND... (stdin goes to the command)
  local name=$1 code=$2 want=$3 got rc from
  shift 3
  from=$(wc -l <containerd.log)
  got=$(timeout 120 "$@" 2>err.txt | tr -d '\r'; exit "${PIPESTATUS[0]}")
  rc=$?
  if [ $rc = "$code" ] && [[ $want == "*" || $got == "$want" ]]; then
    echo "ok   $name"
    return
  fi
  fails=$((fails + 1))
  echo "FAIL $name"
  { echo "exit $rc, wanted $code; output: $got"; echo "stderr:"; tail -c 1200 err.txt
    echo "containerd:"; tail -n +$from containerd.log | grep -v 'level=debug' | tail -c 1500
    echo "snapshotter:"; tail -c 500 snapshotter.log; } | say error "$name" 
}
stopped() { # TASK: `kill` only sends the signal, and `delete` wants the task to have ended
  for _ in $(seq 50); do ctr tasks ls | grep -q "^$1 .*STOPPED" && return; sleep 0.2; done
}
deleted() { # `ctr tasks delete` exits with 0 and only warns about the task's own exit code
  ctr tasks delete "$@" 2>&1 | grep -o "exit code [0-9]*"
}
export -f deleted
image=docker.io/library/alpine:3.20
run="ctr run --snapshotter winlinux --runtime io.containerd.winlinux.v1"

check version 0 "*" ctr version </dev/null
check pull 0 "*" ctr images pull --platform linux/amd64 --snapshotter winlinux $image </dev/null
# ctr takes only the manifest for Windows from an index, so the name has to be that of the manifest
index=$(ctr images ls "name==$image" | awk 'NR == 2 { print $3 }')
manifest=$(ctr content get "$index" | python -c '
import json, sys
print(next(m["digest"] for m in json.load(sys.stdin)["manifests"]
           if m["platform"]["os"] == "linux" and m["platform"]["architecture"] == "amd64"))' | tr -d '\r')
check pull-manifest 0 "*" ctr images pull --platform linux/amd64 --snapshotter winlinux "docker.io/library/alpine@$manifest" </dev/null
check tag 0 "*" ctr images tag --force "docker.io/library/alpine@$manifest" $image </dev/null

check echo 0 ok $run --rm $image test /bin/echo ok </dev/null
check exit-code 7 out $run --rm $image test /bin/sh -c 'echo out; echo err >&2; exit 7' </dev/null
seq 100000 >numbers
check stdin 0 100000 $run --rm $image test wc -l <numbers
check env-cwd-user 0 "/tmp 1 nobody" $run --rm --env A=1 --cwd /tmp --user nobody $image test /bin/sh -c 'echo $PWD $A $(id -un)' </dev/null

for c in c1 c2 c3; do
  check "detached-$c" 0 "*" $run -d $image $c /bin/sh -c 'trap "exit 3" TERM; while :; do sleep 0.2; done' </dev/null
done
check running 0 3 bash -c "ctr tasks ls | grep -c RUNNING" </dev/null
check exec 5 hello ctr tasks exec --exec-id e1 c1 /bin/sh -c 'cat; exit 5' <<<hello
check exec-ps 0 "*" ctr tasks exec --exec-id e2 c1 ps </dev/null
check kill-term 0 "*" ctr tasks kill -s SIGTERM c1 </dev/null
stopped c1
check delete-code 0 "exit code 3" bash -c "deleted c1" </dev/null
check delete-running 1 "*" ctr tasks delete c2 </dev/null
check kill-kill 0 "*" ctr tasks kill -s SIGKILL c2 </dev/null
stopped c2
check delete-killed 0 "exit code 137" bash -c "deleted c2" </dev/null
check start-again 0 "*" ctr tasks start -d c2 </dev/null
check delete-force 0 "exit code 137" bash -c "deleted -f c2" </dev/null
check delete-force-3 0 "exit code 137" bash -c "deleted -f c3" </dev/null
check containers-delete 0 "*" ctr containers delete c1 c2 c3 </dev/null
check no-active-snapshots 0 "" bash -c "ctr snapshots --snapshotter winlinux ls | awk 'NR > 1 && !/Committed/'" </dev/null
check image-delete 0 "*" ctr images rm --sync $image "docker.io/library/alpine@$manifest" </dev/null
check nothing-left 0 "" bash -c "ctr snapshots --snapshotter winlinux ls | awk 'NR > 1'" </dev/null
sleep 2
check shims-gone 1 "" bash -c 'tasklist | grep -i "containerd-shim-winlinux\|winlinux.exe"' </dev/null

echo "$fails failed" | cat - version.txt | say notice "containerd test"
[ $fails = 0 ] || { grep -v 'level=debug' containerd.log | say error containerd.log; exit 1; }
