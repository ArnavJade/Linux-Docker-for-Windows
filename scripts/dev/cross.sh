#!/bin/bash
# Builds and checks winlinux on a Linux machine, for when no Windows one is at hand.
#   scripts/dev/cross.sh build            the release exes, target/x86_64-pc-windows-gnu/release
#   scripts/dev/cross.sh clippy           as the gate, warnings are errors
#   scripts/dev/cross.sh test [ARGS]      unit tests under Wine, compared with tests/wine.txt: Wine has no
#                                     private namespaces and other file locks, so many cannot pass there
#   scripts/dev/cross.sh arm              do the arm64 fixtures compile? (rustup target add aarch64-unknown-linux-musl)
#   scripts/dev/cross.sh fixtures [NAME]  the Linux fixtures on this kernel, in Docker: the reference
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
clippy)
  cargo clippy --workspace --all-targets --target $T "$@" -- -D warnings || exit 1
  # alone, as the gate builds some: a feature of windows-sys may be missing that another crate asks for
  for c in crates/*/; do cargo check -q --target $T -p "$(basename $c)" || exit 1; done ;;
wine) # the runner: with the session's own environment Wine 9 ends in "free(): invalid pointer"
  keep=(); while IFS= read -r v; do keep+=("$v"); done < <(env | grep -E '^(WINLINUX|RUST|CARGO)_')
  exec env -i PATH=/usr/bin:/bin HOME="$HOME" WINEPREFIX="$HOME/.wine-winlinux" WINEDEBUG=-all "${keep[@]}" \
    /usr/lib/wine/wine64 "$@" ;;
test)
  export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER="$PWD/scripts/dev/cross.sh wine"
  log=target/wine-tests.txt; mkdir -p target
  cargo test --release --target $T --workspace --exclude docker-api --exclude containerd-shim \
    --no-fail-fast "$@" 2>&1 | tr -d '\r' > $log
  grep -E '^error(\[|: could not compile)' -A8 $log && exit 1
  sed -nE 's/^test (.*) \.\.\. ok(error: .*)?$/\1/p' $log | sort > target/wine-pass.txt
  [ $# -gt 0 ] && { cat target/wine-pass.txt; exit; }
  bad=$(comm -13 target/wine-pass.txt <(sort tests/wine.txt))
  echo "$(wc -l < target/wine-pass.txt) pass under Wine"
  [ -z "$bad" ] || { echo "these used to pass:"; echo "$bad"; exit 1; } ;;
arm)
  mkdir -p target/fixtures-arm64
  for n in $(sed -n '/\$arm = /,/tmpfs/p' scripts/dev/build-fixtures.ps1 | grep -oE "'[a-z0-9_]+'" | tr -d "'"); do
    rustc --target aarch64-unknown-linux-musl -C linker=rust-lld -C linker-flavor=ld.lld -C target-feature=+crt-static \
      -C opt-level=2 --edition 2024 --cap-lints allow tests/fixtures/$n.rs -o target/fixtures-arm64/$n || exit 1
  done ;;
fixtures)
  mkdir -p target/fixtures; fail=0
  [ $# -gt 0 ] || set -- $(basename -s .rs -a tests/fixtures/*.rs)
  for n; do
    src=tests/fixtures/$n.rs; out=target/fixtures/$n
    if [ ! -e $out ] || [ $src -nt $out ]; then
      rustc --target x86_64-unknown-linux-musl -C linker=rust-lld -C linker-flavor=ld.lld -C target-feature=+crt-static \
        -C opt-level=2 --edition 2024 --cap-lints allow $src -o $out || exit 1
    fi
    case $n in hello|sys_basic) continue ;; esac # no "NAME OK" line / needs arguments
    # pid 1, as in CI: it ignores the SIGTERM of `timeout`, so the container is removed
    log=$(timeout -k 1 60 docker run --rm --name "fx-$n-$$" --security-opt seccomp=unconfined --tmpfs /q:size=1m \
      -v "$PWD/target/fixtures:/f:ro" alpine:3.20 /f/$n 2>&1)
    docker rm -f "fx-$n-$$" > /dev/null 2>&1
    if grep -q "^$n OK" <<< "$log"; then echo "ok   $n"; else echo "FAIL $n"; tail -6 <<< "$log"; fail=1; fi
  done
  exit $fail ;;
*) sed -n '2,9p' "$0"; exit 2 ;;
esac
