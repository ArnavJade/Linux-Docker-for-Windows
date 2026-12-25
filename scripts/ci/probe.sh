#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== s3-postgres: is the server down 4 s after SIGTERM, without and with other work on the machine"
D=$(cygpath -m "$PWD"); mkdir -p r
new=$PWD/target/release/winlinux.exe; old=$PWD/old/winlinux.exe
for e in new old; do
  [ -e ${!e} ] || { echo "## no $e"; continue; }
  for i in postgres:16-alpine alpine:3.20; do WINLINUX_ROOT="$D/root-$e" timeout 300 ${!e} pull $i 2>&1 | tail -1; done
done
worker() { # exe, phase, number, end in seconds, options of run
  local e=$1 ph=$2 w=$3 end=$4 i=0 f rc; shift 4
  export WINLINUX_ROOT="$D/root-$e"
  while [ $SECONDS -lt $end ]; do
    i=$((i + 1)); f=r/$ph-$w-$i
    timeout 150 ${!e} run "$@" -v "$D/scripts/ci:/s:ro" postgres:16-alpine sh /s/pg-rounds.sh $((15400 + w)) > $f.txt 2> $f.err
    rc=$?
    grep -a '^@' $f.txt >> r/$ph.all || echo "@ rc=$rc no answer" >> r/$ph.all
    grep -aq '^@ ok ' $f.txt && [ $rc = 0 ] && rm $f.txt $f.err
  done
}
load() { # what the gate does beside it: files that are synced, many small files, forks, pure computing
  export WINLINUX_ROOT="$D/root-new"
  while :; do
    timeout 60 $new run alpine:3.20 sh -c 'for k in 1 2 3; do dd if=/dev/zero of=/tmp/f$k bs=1M count=150 conv=fsync 2>/dev/null & done
      for d in $(seq 6); do cp -r /etc /tmp/e$d; done; for n in $(seq 150); do /bin/true; done; wait; sync' > /dev/null 2>&1
  done
}
phase() { # name, exe, minutes, loads
  local end=$((SECONDS + $3 * 60)) ps= ls=
  for n in $(seq $4); do load & ls="$ls $!"; done
  worker $2 $1 1 $end & ps="$ps $!"; worker $2 $1 2 $end & ps="$ps $!"; worker $2 $1 3 $end --strace & ps="$ps $!"
  wait $ps; [ -z "$ls" ] || kill $ls
  echo "## $1: $(grep -c '^@ ok' r/$1.all) good, $(grep -vc '^@ ok' r/$1.all) bad"
  awk '/initdb/{for(i=3;i<=11;i+=2){n=$i;v=$(i+1);s[n]+=v;if(v>m[n])m[n]=v};c++} END{for(n in s)printf "%s mean %d max %d; ",n,s[n]/c,m[n];print ""}' r/$1.all | sed 's/^/## /'
  grep -v '^@ ok' r/$1.all | cut -c1-200 | head -6 | sed 's/^/## /'
}
phase quiet new 6 0; phase busy new 9 2; phase old old 8 2
for f in $(ls r/*.txt | head -12); do
  echo "=================== $f"; tr -d '\r' < $f | cut -c1-300 | head -100
  echo "------- stderr"; tr -d '\r' < ${f%.txt}.err | grep -av '^\[strace' | tail -15 | cut -c1-300
  # the last call of each thread, those that wait included
  grep -a '^\[strace' ${f%.txt}.err | awk '{k=$2" "$3; if(!(k in l))o[++n]=k; l[k]=$0} END{for(i=1;i<=n;i++)if(l[o[i]]!~/exit_group|= exit/)print l[o[i]]}' | cut -c1-220 | tail -30
done
