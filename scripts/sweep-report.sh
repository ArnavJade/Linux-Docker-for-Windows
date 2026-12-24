#!/bin/bash
# Annotations with the results in the folder DIR of a sweep.sh: they can be read through
# GitHub's API without a login, logs cannot. Usage: scripts/sweep-report.sh DIR
cd "$1" || exit 1
say() { # LEVEL TITLE, text on stdin
  echo "::$1 title=$2::$(sed 's/%/%25/g; s/\r/%0D/g' | awk '{printf "%s%%0A", $0}')"
}
clean() { tr -d '\r\000' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | cut -c1-300; }
grep -h '^PASS' sweep-summary.txt | cut -c1-60 | paste -sd, | head -c 3800 | say notice pass
mkdir -p why && rm -f why/*
grep -v '^PASS' sweep-summary.txt | while read -r r n rest; do
  echo "## $r $n $rest"
  l=sweep-$n.log; [ "$r" = PULL-FAIL ] && l=sweep-$n.pull.log
  # where the calls first differ from those on Linux
  [ ! -s sweep-$n.why ] || clean < sweep-$n.why | head -24
  # what we do not implement, then what went wrong, then the end
  clean < "$l" | grep -E 'winlinux|not implemented|panicked' | sort | uniq -c | sort -rn | head -6
  clean < "$l" | grep -iE 'error|fatal|exception|cannot|denied|unsupported' | grep -v winlinux | head -6
  echo "  ..."; clean < "$l" | tail -8
done > why.txt
for f in sweep-*.why; do # of tests that passed, with TRACE=1
  n=${f#sweep-}; n=${n%.why}
  [ -s "$f" ] && grep -q "^PASS $n " sweep-summary.txt || continue
  echo "## passed, compared: $n"; clean < "$f" | head -16
done >> why.txt
split -C 3600 -d why.txt why/
i=0; for f in why/*; do
  [ -s "$f" ] && [ $i -lt 18 ] || break
  say "$(echo notice warning | cut -d' ' -f$((i / 9 + 1)))" "why $(basename "$f")" < "$f"; i=$((i + 1))
done
exit 0
