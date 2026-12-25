#!/bin/bash
# Annotations with the results in the folder DIR of a sweep.sh: they can be read through
# GitHub's API without a login, logs cannot. Usage: scripts/ci/sweep-report.sh DIR
cd "$1" || exit 1
say() { # LEVEL TITLE, text on stdin
  echo "::$1 title=$2::$(sed 's/%/%25/g; s/\r/%0D/g' | awk '{printf "%s%%0A", $0}')"
}
clean() { tr -d '\r\000' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | cut -c1-420; }
# a hang of mono came and went with the runner
grep -m1 'model name' /proc/cpuinfo 2>/dev/null | say notice cpu
grep -h '^PASS' sweep-summary.txt | cut -c1-60 | paste -sd, | head -c 3800 | say notice pass
mkdir -p why && rm -f why/*
grep -v '^PASS' sweep-summary.txt | while read -r r n rest; do
  echo "## $r $n $rest"
  # all of it, for the log of the job: what is said below has little room (an indent, or a line could be a command to GitHub)
  for f in sweep-$n.log sweep-$n.why; do
    [ ! -s $f ] || { echo "=== $f"; tr -d '\r\000' < $f | cut -c1-2000 | head -c 400000; echo; } | sed 's/^/ /' >&2
  done
  l=sweep-$n.log; [ "$r" = PULL-FAIL ] && l=sweep-$n.pull.log
  # where the calls first differ from those on Linux
  [ ! -s sweep-$n.why ] || clean < sweep-$n.why | head -130
  # the engine's own panics with their place, the first one first: the others follow from it
  clean < "$l" | grep -A1 'panicked at' | grep -v '^--' | head -12
  # what we do not implement, then what went wrong, then the end
  # a crash of a program with its callers (`post_mortem` in process/postmortem.rs), in order: the last one
  clean < "$l" | awk '/winlinux: guest fault/ { b = ""; k = 0 } /winlinux: guest fault|winlinux:   / { if (k++ < 48) b = b $0 "\n" } END { printf "%s", b }'
  clean < "$l" | grep -E 'winlinux|not implemented|panicked' | grep -v 'winlinux:   ' | sort | uniq -c | sort -rn | head -6
  clean < "$l" | grep -iE 'error|fatal|exception|cannot|denied|unsupported' | grep -v winlinux | head -6
  echo "  ..."; clean < "$l" | grep -v 'winlinux:   ' | tail -40
done > why.txt
for f in sweep-*.why; do # of tests that passed, with TRACE=1
  n=${f#sweep-}; n=${n%.why}
  [ -s "$f" ] && grep -q "^PASS $n " sweep-summary.txt || continue
  echo "## passed, compared: $n"; clean < "$f" | head -16; clean < "$f" | sed 1,16d | grep "winlinux: busy" | head -70
done >> why.txt
split -C 3600 -d why.txt why/
i=0; for f in why/*; do
  [ -s "$f" ] && [ $i -lt 18 ] || break
  say "$(echo notice warning | cut -d' ' -f$((i / 9 + 1)))" "why $(basename "$f")" < "$f"; i=$((i + 1))
done
exit 0
