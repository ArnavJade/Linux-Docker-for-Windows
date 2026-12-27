#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== P43: who stands still when socktimeo is late: the machine, the container or one program of it?"
export WINLINUX_ROOT="$(cygpath -m "$PWD")/root"; mkdir -p f
rustc --target x86_64-unknown-linux-musl $(tr -d '\r' < tests/fixtures/rustc.flags) tests/fixtures/socktimeo.rs -o f/socktimeo || echo "## does not build"
wl=full/winlinux.exe
$wl pull alpine:3.20 | tail -1
$wl run alpine:3.20 true
end=$((SECONDS + ${1:-480}))
# Windows' own view: a program that sleeps 10 ms at a time
python - $((end - SECONDS)) > gaps.txt 2>&1 <<'P' &
import sys, time
end = last = time.monotonic(); end += int(sys.argv[1])
while last < end:
    time.sleep(0.01); now = time.monotonic()
    if now - last > 0.15: print(time.strftime("%H:%M:%S"), round((now - last) * 1000), flush=True)
    last = now
P
fixture() { # as in the gate, where each shard runs one thing at a time
  while [ $SECONDS -lt $end ]; do
    timeout 100 $wl run --host-elf f/socktimeo alpine:3.20 > o$1.txt 2>&1
    echo "$(date +%H:%M:%S) $? $(grep -a 'failed:' o$1.txt | cut -c1-200)" >> runs.txt
  done
}
load() { while [ $SECONDS -lt $end ]; do $wl run alpine:3.20 sh -c 'for i in 1 2 3 4 5 6 7 8; do ls -lR /etc | md5sum; done' > /dev/null 2>&1; echo >> loads.txt; done; }
fixture 1 & fixture 2 & load & wait
echo "## runs $(wc -l < runs.txt), good $(awk '$2 == 0' runs.txt | wc -l), other containers $(wc -l < loads.txt)"
awk '$2 != 0' runs.txt | head -12 | sed 's/^/## /'
echo "## Windows stood still for more than 150 ms: $(wc -l < gaps.txt) times: $(sort -k2 -rn gaps.txt | head -12 | tr '\n' ';')"
