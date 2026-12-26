#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== the zombie that tini's check saw with F169: who is it, does it stay, does main's engine show it?"
export WINLINUX_ROOT="$(cygpath -m "$PWD")/root"
# the check of sweep.sh, with 20 looks 30 ms apart in place of one
run=$(grep '^tini|' scripts/ci/sweep.sh | tr -d '\r' | sed 's/^tini|.*trusty||//')
look='for n in $(seq 20); do ps -eo stat,ppid,pid,comm | grep "^Z" | sed "s/^/look $n /"; sleep 0.03; done;'
run=${run/'z=$(ps'/"$look z=\$(ps"}
echo "$run"
old/winlinux.exe pull krallin/ubuntu-tini:trusty | tail -1
for r in $(seq 12); do for e in old new; do
  for k in 1 2 3; do
    timeout 60 $e/winlinux.exe run krallin/ubuntu-tini:trusty sh -c "$run" > $e.$r.$k 2>&1 &
  done; wait
done; done
for e in old new; do
  cat $e.*.* | tr -d '\r' > all.$e
  echo "## $e: $(grep -a '^adopted' all.$e | sort | uniq -c | tr '\n' ';')"
  echo "## $e: looks with a zombie, by name: $(grep -a '^look' all.$e | awk '{print $6}' | sort | uniq -c | tr '\n' ' ')"
  # a process that is a zombie in more than one look of a run, and in how many
  for f in $e.*.*; do tr -d '\r' < $f | grep -a '^look' | awk '{print $5, $6}' | sort | uniq -c; done | awk '{print $1, $3}' | sort | uniq -c > $e.stay
  echo "## $e: processes by the number of looks: $(awk '{print $1 "x " $3 " in " $2 " looks;"}' $e.stay | tr '\n' ' ')"
done
grep -a '^look' new.1.1 | head
