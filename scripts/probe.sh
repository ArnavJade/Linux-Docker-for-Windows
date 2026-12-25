#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== s3-postgres: which phase stalls, how often, and does the engine of 107251f do it too"
D=$(cygpath -m "$PWD"); mkdir -p r; export RUST_BACKTRACE=1
new=$PWD/target/release/winlinux.exe; old=$PWD/old/winlinux.exe
for e in new old; do
  [ -e ${!e} ] || { echo "## no $e"; continue; }
  WINLINUX_ROOT="$D/root-$e" timeout 300 ${!e} pull postgres:16-alpine 2>&1 | tail -1
done
worker() { # exe, number, end in seconds, options of run
  local e=$1 w=$2 end=$3 i=0 pause lv f; shift 3
  export WINLINUX_ROOT="$D/root-$e"
  while [ $SECONDS -lt $end ]; do
    i=$((i + 1)); pause=$(((i + w) % 3 * 2)); lv=warning; [ $((i % 4)) = 0 ] && lv=debug2
    f=r/$e-$w-$i
    timeout 120 ${!e} run "$@" -v "$D/scripts:/s:ro" postgres:16-alpine sh /s/pg-rounds.sh $pause $lv > $f.txt 2> $f.err
    rc=$?
    grep -aq '^@ ok ' $f.txt && [ $rc = 0 ] && { grep -a '^@' $f.txt >> r/$e.ok; rm $f.txt $f.err; continue; }
    echo "rc $rc pause $pause $lv: $(grep -a '^@' $f.txt || echo 'no answer')" >> r/$e.bad
  done
}
round() { # exe, minutes, options
  local e=$1 end=$((SECONDS + $2 * 60)); shift 2
  for w in 1 2 3; do worker $e "$w$#" $end "$@" & done; wait
}
round new 7; round old 5; round new 3; round old 3; round new 3 --strace
for e in new old; do
  echo "## $e: $(cat r/$e.ok | wc -l) good, $(cat r/$e.bad 2>/dev/null | wc -l) bad"
  awk '{for(i=3;i<=9;i+=2){n=$i;v=$(i+1);s[n]+=v;if(v>m[n])m[n]=v}} END{for(n in s)printf "%s mean %d max %d; ",n,s[n]/NR,m[n];print ""}' r/$e.ok | sed 's/^/## /'
  sort r/$e.bad 2>/dev/null | cut -c1-200 | head -12 | sed 's/^/## /'
done
for f in $(ls r/*.txt | head -14); do
  echo "=================== $f"; tr -d '\r' < $f | cut -c1-400 | head -120
  echo "------- stderr"; tr -d '\r' < ${f%.txt}.err | grep -av '^\[strace' | tail -15 | cut -c1-300
  grep -a '^\[strace' ${f%.txt}.err | tail -150 | cut -c1-220
done
