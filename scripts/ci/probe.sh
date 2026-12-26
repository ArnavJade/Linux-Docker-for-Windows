#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== do F169, F184 and F188 make forks slower? seconds of each fixture, the engines by turns on one machine"
export WINLINUX_ROOT="$(cygpath -m "$PWD")/root"; mkdir -p f
for n in forksig unix procs children; do
  rustc --target x86_64-unknown-linux-musl $(tr -d '\r' < tests/fixtures/rustc.flags) tests/fixtures/$n.rs -o f/$n || echo "## $n does not build"
done
main/winlinux.exe pull alpine:3.20 | tail -1
main/winlinux.exe run alpine:3.20 true
cat > forks.sh <<'S'
i=0; while [ $i -lt 300 ]; do (:); i=$((i+1)); done
S
for r in 1 2 3 4 5; do for e in main f169 new; do
  for n in forks forksig unix procs children; do
    [ $n = forksig ] && [ $r -gt 2 ] && continue # 10 s and more on main, which fails it
    t0=$(date +%s%N)
    if [ $n = forks ]; then timeout 100 $e/winlinux.exe run alpine:3.20 sh -c "$(cat forks.sh)" > o.txt 2>&1
    else timeout 100 $e/winlinux.exe run --security-opt seccomp=unconfined --host-elf f/$n alpine:3.20 > o.txt 2>&1; fi
    rc=$?; echo "$n $e $((($(date +%s%N) - t0) / 1000000)) $rc" | tee -a times.txt
  done
done; done
for n in forks forksig unix procs children; do for e in main f169 new; do
  echo "## $n $e ms: $(awk -v n=$n -v e=$e '$1 == n && $2 == e {print $3 ($4 ? "(rc " $4 ")" : "")}' times.txt | sort -n | tr '\n' ' ')"
done; done
