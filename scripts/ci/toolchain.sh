#!/bin/bash
# Installs the toolchain that rust-toolchain.toml names, on a Windows runner. By its name: rustup takes a
# name with the host in it from that file only if it is installed already ("target tuple in channel name").
C=$(sed -nE 's/^channel = "([^"]+)".*/\1/p' "$(dirname "$0")/../../rust-toolchain.toml")
exec rustup toolchain install "$C" --profile minimal -c clippy,rustfmt,llvm-tools --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
