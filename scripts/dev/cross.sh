#!/bin/bash
# Builds and checks winlinux on a Linux machine, for when no Windows one is at hand.
#   scripts/dev/cross.sh build            the release exes, target/x86_64-pc-windows-gnu/release
#   scripts/dev/cross.sh fmt [--check]    plain `cargo fmt` finds no toolchain here: the pinned name has Windows in it
#   scripts/dev/cross.sh clippy           as the gate, warnings are errors
#   scripts/dev/cross.sh test [ARGS]      unit tests under Wine, compared with tests/wine.txt: Wine has no
#                                     private namespaces and other file locks, so many cannot pass there
#   scripts/dev/cross.sh arm              do the arm64 fixtures compile? (rustup target add aarch64-unknown-linux-musl)
#   scripts/dev/cross.sh fixtures [NAME]  what real Linux does (Docker): fixtures without a stored result, or NAME (truth.py)
# Needs gcc-mingw-w64-x86-64, wine64, a running dockerd, and Rust: `scripts/dev/cross.sh setup`.
set -uo pipefail
cd "$(dirname "$0")/../.."
export RUSTUP_TOOLCHAIN=$(sed -nE 's/^channel = "([0-9.]+)-.*/\1/p' rust-toolchain.toml)
T=x86_64-pc-windows-gnu
cmd=${1:-build}; shift
case $cmd in
setup)
  rustup toolchain install $RUSTUP_TOOLCHAIN --profile minimal -c clippy,rustfmt,llvm-tools --target $T --target x86_64-unknown-linux-musl
  dpkg -s gcc-mingw-w64-x86-64 wine64 > /dev/null 2>&1 || apt-get install -y -qq gcc-mingw-w64-x86-64 wine64 ;;
build) exec cargo build --release --target $T -p cli-runner -p docker-api -p containerd-shim "$@" ;;
fmt) exec cargo fmt --all "$@" ;;
clippy)
  cargo clippy --workspace --all-targets --target $T "$@" -- -D warnings || exit 1
  # alone, as the gate builds some: a feature of windows-sys may be missing that another crate asks for
  for c in crates/*/; do cargo check -q --target $T -p "$(basename $c)" || exit 1; done ;;
wine) # the runner: with the session's own environment Wine 9 ends in "free(): invalid pointer"
  keep=(); while IFS= read -r v; do keep+=("$v"); done < <(env | grep -E '^(WINLINUX|RUST|CARGO)_')
  # no private namespace for the engine's named objects in Wine: a plain directory, `named::wine`
  exec env -i PATH=/usr/bin:/bin HOME="$HOME" WINEPREFIX="$HOME/.wine-winlinux" WINEDEBUG=-all WINLINUX_NO_SANDBOX=1 "${keep[@]}" \
    /usr/lib/wine/wine64 "$@" ;;
test)
  export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER="$PWD/scripts/dev/cross.sh wine"
  log=target/wine-tests.txt; mkdir -p target
  # what killed runs left: Wine gives out the same process numbers again, and names have them
  find "$HOME"/.wine-winlinux/drive_c/users/*/Temp -mindepth 1 -maxdepth 1 -mmin +20 \
    \( -name 'winlinux-*' -o -name 'wl-*' \) -exec rm -rf {} + 2>/dev/null
  # skipped here, both run on Windows: the first waits for good in Wine, the second takes the
  # process of mem_tests and the tests after it down now and then (causes not looked for)
  skip=(--skip udp_and_tcp_reach_the_target --skip stubs_go_behind_the_arena); [[ " $* " == *" -- "* ]] || skip=(-- "${skip[@]}")
  cargo test --release --target $T --workspace --exclude docker-api --exclude containerd-shim \
    --no-fail-fast "$@" "${skip[@]}" 2>&1 | tr -d '\r' > $log
  # of these two only the unit tests: the others start the daemon, which needs Windows
  [ $# -gt 0 ] || cargo test --release --target $T -p docker-api -p containerd-shim --lib --bins \
    --no-fail-fast 2>&1 | tr -d '\r' >> $log
  grep -E '^error(\[|: could not compile)' -A8 $log && exit 1
  sed -nE 's/^test (.*) \.\.\. ok(error: .*)?$/\1/p' $log | sort > target/wine-pass.txt
  [ $# -gt 0 ] && { cat target/wine-pass.txt; exit; }
  bad=$(comm -13 target/wine-pass.txt <(sort tests/wine.txt))
  echo "$(wc -l < target/wine-pass.txt) pass under Wine"
  [ -z "$bad" ] || { echo "these used to pass:"; echo "$bad"; exit 1; } ;;
arm)
  mkdir -p target/fixtures-arm64
  for n in $(sed -n '/\$arm = /,/tmpfs/p' scripts/dev/build-fixtures.ps1 | grep -oE "'[a-z0-9_]+'" | tr -d "'"); do
    rustc --target aarch64-unknown-linux-musl $(cat tests/fixtures/rustc.flags) tests/fixtures/$n.rs -o target/fixtures-arm64/$n || exit 1
  done ;;
fixtures) exec python3 scripts/ci/truth.py record fixtures "$@" ;;
*) sed -n '2,10p' "$0"; exit 2 ;;
esac
