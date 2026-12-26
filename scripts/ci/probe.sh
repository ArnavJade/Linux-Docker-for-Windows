#!/bin/bash
# The question of the day for .github/workflows/probe.yml. Lines with ## go into the annotation.
export MSYS_NO_PATHCONV=1
echo "== do the new checks of batch 2 fail on the engine of main (c779441)? F169, F184, F188"
export WINLINUX_ROOT="$(cygpath -m "$PWD")/root"; w=$PWD/old/winlinux.exe; mkdir -p f
cp tests/fixtures/forksig.rs f/
net="rest_of_a_message child_keeps_the_port_shared child_shuts_down_the_sending"
for n in $net; do # each check alone: the fixture ends with the first that fails
  sed 's/^fn main() {/#[allow(dead_code)]\nfn all() {/' tests/fixtures/net.rs > f/$n.rs
  echo "fn main() { $n(); println!(\"net OK\"); }" >> f/$n.rs
done
for n in forksig $net; do
  rustc --target x86_64-unknown-linux-musl $(tr -d '\r' < tests/fixtures/rustc.flags) f/$n.rs -o f/$n || echo "## $n does not build"
done
$w pull alpine:3.20 | tail -1
for i in 1 2 3; do
  timeout 200 $w run --host-elf f/forksig alpine:3.20 > out.txt 2>&1; rc=$?
  echo "## forksig $i rc=$rc: $(tr -d '\r' < out.txt | grep -a '^[AB]: \|OK' | tr '\n' ' ')"; tail -5 out.txt
done
for n in $net; do for i in 1 2; do
  timeout 100 $w run --host-elf f/$n alpine:3.20 > out.txt 2>&1; rc=$?
  echo "## $n $i rc=$rc: $(tr -d '\r' < out.txt | grep -av '^note' | cut -c1-200 | head -5 | tr '\n' ' ')"
done; done
