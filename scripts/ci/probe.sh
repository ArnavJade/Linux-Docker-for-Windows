#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== F188 alone (05fd056: main and SO_REUSEPORT after a fork): its check, and images that share or hand on ports"
export WINLINUX_ROOT="$(cygpath -m "$PWD")/root"; w=$PWD/old/target/release/winlinux.exe; mkdir -p f
n=child_keeps_the_port_shared
sed 's/^fn main() {/#[allow(dead_code)]\nfn all() {/' tests/fixtures/net.rs > f/$n.rs
echo "fn main() { $n(); println!(\"net OK\"); }" >> f/$n.rs
rustc --target x86_64-unknown-linux-musl $(tr -d '\r' < tests/fixtures/rustc.flags) f/$n.rs -o f/$n || echo "## $n does not build"
$w pull alpine:3.20 | tail -1
for i in 1 2 3; do for o in "" "--network bridge"; do
  timeout 100 $w run $o --host-elf f/$n alpine:3.20 > out.txt 2>&1; rc=$?
  echo "## $n $o rc=$rc: $(tr -d '\r' < out.txt | grep -av '^note' | cut -c1-200 | head -5 | tr '\n' ' ')"
done; done
W=$w bash scripts/ci/sweep.sh -j 3 haproxy nginxupgrade envoy unbound bind9 squid 2>&1 | grep -a "PASS\|FAIL" | sed 's/^/## /'
