#!/bin/bash
# Checks the rewriter against the programs of real images, on Linux and without running them (E1 in
# docs/archive/FASTER.md): is a system call missed, does a patch begin inside an instruction? Run it before a
# push that touches crates/engine-cpu. Usage: scripts/dev/corpus.sh [IMAGE...]; needs what cross.sh needs.
# The images are unpacked once, into target/corpus (some GB for the default list).
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
# C libraries of different age, crypto libraries, compilers with tables of their own in .text
[ $# -gt 0 ] || set -- alpine:3.20 debian:12-slim ubuntu:24.04 ubuntu:20.04 archlinux fedora:41 nginx:latest \
  mysql:8 python:3.12-slim node:22-slim eclipse-temurin:21 golang:1.23-alpine pandoc/core kong:3 redis:7 \
  mcr.microsoft.com/dotnet/sdk:8.0 envoyproxy/envoy:v1.31-latest
D=$PWD/target/corpus; mkdir -p "$D"
for i; do
  to=$D/$(tr -c 'a-zA-Z0-9.\n' _ <<<"$i")
  [ -d "$to" ] && continue
  id=$(docker create "$i" /none 2>/dev/null | tail -1); [ -n "$id" ] || { echo "no image $i"; continue; }
  # untrusted: only files, and nobody runs them
  mkdir "$to.part" && docker export "$id" | tar -x -C "$to.part" --no-same-owner --no-same-permissions --exclude='dev/*' &&
    chmod -R u+rwX "$to.part" && mv "$to.part" "$to"
  docker rm "$id" >/dev/null
done
for i; do
  find "$D/$(tr -c 'a-zA-Z0-9.\n' _ <<<"$i")" -type f -size +1k -print0 2>/dev/null
done | xargs -0 grep -lsaPm1 '\A\x7fELF\x02\x01' | xargs -d '\n' sha256sum | sort -u -k1,1 | cut -c67- | sed 's/^/Z:/' >"$D/list.txt"
echo "$(wc -l <"$D/list.txt") different programs and libraries"
[ -s "$D/list.txt" ] || exit 1
export RUSTUP_TOOLCHAIN=$(sed -nE 's/^channel = "([0-9.]+)-.*/\1/p' rust-toolchain.toml) WINLINUX_CORPUS="Z:$D/list.txt" CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER="$PWD/scripts/dev/cross.sh wine"
cargo test --release --target x86_64-pc-windows-gnu -p engine-cpu --test corpus -- --ignored --nocapture 2>&1 |
  grep -E '^(missed\??|torn|error|[0-9]+ system|test .*(ok|FAILED)$)'
