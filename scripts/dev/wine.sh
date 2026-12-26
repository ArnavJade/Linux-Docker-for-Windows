#!/usr/bin/env bash
# Our engine in this Linux container, without Windows: winlinux.exe under Wine (docs/PIPELINE.md §3.1).
#   wine.sh setup          builds the Wine for it, once per container (about 1 min); then `pull-from-docker alpine:3.20` for the fixtures
#   wine.sh run ...        winlinux.exe of target/ with its arguments, as on Windows (also pull, exec, images)
#   wine.sh pull-from-docker IMAGE [linux/arm64]   an image that Docker here has, through a registry on this machine
# WD=+seh,+file ... shows Wine's own trace, EXE= another program, SECS= the limit (60).
#
# Why a Wine of our own: an x86-64 guest sets FS for its threads, and Wine's Linux side needs FS too. Wine switches
# it only for 32-bit programs; wine-fs.patch lets it do so for all. It also makes Wine do as Windows does where our
# engine needs it: reservations of terabytes that cost nothing, views at any page of a placeholder, the end of a process
# without a stack for its exception, timers that are set again, adapters on a kernel without IPv6 (docs/PROBLEMS.md, P8 and
# P13 to P15). The rest is the Wine of the distribution.
set -euo pipefail
cd "$(dirname "$0")/../.."
HOME_=${WINLINUX_WINE:-$HOME/.cache/winlinux-wine}
WL=$HOME_/tree/lib/wine/wine64
wine() {
  exec env -i PATH=/usr/bin:/bin HOME="$HOME" WINEPREFIX="$HOME_/prefix" WINEDEBUG="${WD:--all}" WINLINUX_NO_SANDBOX=1 \
    WINLINUX_ROOT="Z:${HOME_//\//\\}\\store" $(env | grep -E '^WINLINUX_(STRACE|WARN|TIMING|PIPE|VEH)' || true) \
    timeout -k 5 "${SECS:-60}" "$WL" "$@"
}
setup() {
  [ -x "$WL" ] && [ -e "$HOME_/done" ] && return
  command -v wine64 >/dev/null || [ -x /usr/lib/wine/wine64 ] || apt-get install -y -q --no-install-recommends wine64
  apt-get install -y -q --no-install-recommends flex bison autoconf gcc make patch libvulkan-dev khronos-api \
    libgl-dev libxml-libxml-perl > /dev/null
  local v at
  v=$(dpkg-query -W -f '${Version}' wine64); at=http://archive.ubuntu.com/ubuntu/pool/universe/w/wine
  rm -rf "$HOME_/src" "$HOME_/build"; mkdir -p "$HOME_/src" "$HOME_/build"
  curl -sSfL "$at/wine_${v%-*}.orig.tar.xz" | tar xJ -C "$HOME_/src" --strip-components=1
  curl -sSfL "$at/wine_$v.debian.tar.xz" | tar xJ -C "$HOME_/src"
  local ours=$PWD/scripts/dev/wine-fs.patch
  (
    cd "$HOME_/src"
    grep -v '^#\|^$' debian/patches/series | while read -r p; do patch -s -p1 -f < "debian/patches/$p"; done
    patch -p1 -f < "$ours"
    # what debian/rules makes; the parts of Wine that are not built only have to be there
    ./debian/scripts/generate server/trace.generated make_requests
    ./debian/scripts/generate server/request.generated make_requests
    ./tools/make_requests
    (cd dlls/winevulkan && ./make_vulkan -x /usr/share/vulkan/registry/vk.xml) & (cd dlls/opengl32 && ./make_opengl) &
    (cd dlls/dsound && ./make_fir) & wait
    sed -n '/override_dh_auto_configure/,/execute wine/p' debian/rules | grep -P '^\tln -sf' | bash
    ln -sf /usr/share/misc/config.sub /usr/share/misc/config.guess tools
    for f in $(grep -oE '[a-z0-9_]+\.nls' nls/Makefile.in | sed 's#^#nls/#') \
      $(grep -oE '"(dlls|include|libs|programs)/[a-z0-9_./]+\.(c|h|rc)"' tools/make_unicode | tr -d '"') \
      dlls/dwrite/scripts.c dlls/dwrite/scripts.h; do
      [ -e "$f" ] || touch "$f"
    done
    echo '#define wine_build "wine for winlinux"' > dlls/ntdll/unix/version.h
    autoreconf -f
    cd ../build
    ../src/configure --enable-win64 --prefix=/usr --bindir=/usr/lib/wine --libdir=/usr/lib/x86_64-linux-gnu --without-x \
      --without-freetype --disable-tests --without-mingw --without-vulkan
    ln -sf "$HOME_/src/include/wine/server_tmpdir.h" include/wine/server_tmpdir.h
    make -j"$(nproc)" dlls/ntdll/ntdll.so dlls/nsiproxy.sys/nsiproxy.so server/wineserver
  ) > "$HOME_/build.log" 2>&1 || { tail -20 "$HOME_/build.log"; exit 1; }
  mkdir -p "$HOME_/tree/lib/x86_64-linux-gnu" "$HOME_/tree/share"
  cp -a /usr/lib/wine "$HOME_/tree/lib/"; cp -a /usr/lib/x86_64-linux-gnu/wine "$HOME_/tree/lib/x86_64-linux-gnu/"
  ln -sfn /usr/share/wine "$HOME_/tree/share/wine"
  for f in /usr/share/wine/*; do ln -sfn "$f" "$HOME_/tree/share/"; done
  cp "$HOME_"/build/dlls/{ntdll/ntdll,nsiproxy.sys/nsiproxy}.so "$HOME_/tree/lib/x86_64-linux-gnu/wine/x86_64-unix/"
  cp "$HOME_/build/server/wineserver" "$HOME_/tree/lib/wine/wineserver64"
  printf '#!/bin/sh\nexec "${0%%/*}/wineserver64" -p0 "$@"\n' > "$HOME_/tree/lib/wine/wineserver" # Debian's starts the one in /usr
  rm -rf "$HOME_/src" "$HOME_/build"
  (wine cmd /c ver) > /dev/null 2>&1 || true
  touch "$HOME_/done"
}
from_docker() {
  local image=$1 platform=${2:-linux/amd64}
  docker inspect wl-registry > /dev/null 2>&1 || docker run -d --name wl-registry -p 127.0.0.1:5055:5000 registry:2 > /dev/null
  docker start wl-registry > /dev/null
  docker pull -q --platform "$platform" "$image" > /dev/null
  docker tag "$image" "localhost:5055/$image"
  docker push -q --platform "$platform" "localhost:5055/$image" > /dev/null
  docker rmi "localhost:5055/$image" > /dev/null
  "$0" pull --platform "$platform" "localhost:5055/$image"
}
case ${1:-} in
setup) setup ;;
pull-from-docker) from_docker "${@:2}" ;;
run|pull|exec|images|inspect-fs|prune) wine "${EXE:-target/x86_64-pc-windows-gnu/release/winlinux.exe}" "$@" ;;
*) sed -n '2,10p' "$0"; exit 2 ;;
esac
