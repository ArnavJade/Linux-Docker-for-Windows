#!/bin/bash
# Records tests of sweep.sh in Docker on Linux: output, exit code, image digest and all system calls
# (E3 in docs/archive/FASTER.md), for diverge.py to compare a `winlinux run --strace` with.
# Usage: scripts/dev/record.sh [-o DIR] NAME...     DIR/NAME.{out,trace.gz,meta}, default target/record;
# without -o, what passed is condensed into tests/truth/images/NAME.gz and its line in tests/truth/images/list.tsv.
# RMI=1 deletes images that were not there before. Containers of a cloud session have no internet:
# tests that download something fail there and are not kept.
# STRACE_OPTS: more for strace, such as "-e inject=chown:error=EPERM", to try what an error of ours does.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
O=target/record KEEP=1; [ "${1:-}" = -o ] && { O=$2 KEEP=; shift 2; }
mkdir -p "$O" target/strace; O=$(cd "$O" && pwd); T=$PWD/target/strace
# strace with its libraries and loader: the image may have none, or others
cp -Lu "$(command -v strace)" "$T/" || exit 1
ldd "$T/strace" | grep -oE '/[^ ]+' | xargs -I{} cp -Lu {} "$T/"
rc=0
for n; do
  bash scripts/ci/sweep-names.sh "$n" >/dev/null || { rc=1; continue; }
  IFS='|' read -r _ to pat img opts cmd <<<"$(grep "^$n|" scripts/ci/sweep.sh)"
  docker image inspect "$img" >/dev/null 2>&1 && had=1 || had=
  docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null || { echo "PULL-FAIL $n"; rc=1; continue; }
  port= path= end= args=()
  if [[ $cmd == @* ]]; then
    read -r port path rest <<<"${cmd#@}"; read -r -a args <<<"$rest"
  elif [ -n "$cmd" ]; then args=(-c "$cmd"); fi
  mapfile -t ep < <(docker image inspect -f '{{range .Config.Entrypoint}}{{println .}}{{end}}' "$img" | sed '/^$/d')
  mapfile -t dc < <(docker image inspect -f '{{range .Config.Cmd}}{{println .}}{{end}}' "$img" | sed '/^$/d')
  if [ -n "$cmd" ] && [ -z "$port" ]; then ep=(sh)
  elif [ ${#args[@]} = 0 ]; then args=("${dc[@]}"); fi
  W=$(mktemp -d); chmod 777 "$W"; docker rm -fv "rec-$n" >/dev/null 2>&1; s=$(date +%s)
  # shellcheck disable=SC2086
  docker run --name "rec-$n" -d --cap-add SYS_PTRACE -v "$T:/.st:ro" -v "$W:/.out" ${port:+-p 127.0.0.1::$port} $opts \
    --entrypoint /.st/ld-linux-x86-64.so.2 "$img" --library-path /.st /.st/strace -f -tt -X raw -y -s 200 ${STRACE_OPTS:-} \
    -o /.out/t "${ep[@]}" "${args[@]}" >/dev/null 2>"$W/err" ||
    { echo "FAIL $n: $(tail -1 "$W/err")"; rc=1; continue; }
  while [ $(($(date +%s) - s)) -lt $((to * 2)) ] && [ "$(docker inspect -f '{{.State.Running}}' "rec-$n")" = true ]; do
    if [ -n "$port" ]; then
      a=$(docker port "rec-$n" "$port" | head -1)
      curl -siL -m 5 "http://$a$path" >"$W/http" 2>/dev/null; grep -qE "$pat" "$W/http" && break
    # strace goes on while servers in the background live
    elif end=$(grep -m1 -E "^$(head -1 "$W/t" 2>/dev/null | cut -d' ' -f1) .*\+\+\+ " "$W/t" 2>/dev/null); then break; fi
    sleep 1
  done
  docker logs "rec-$n" >"$O/$n.out" 2>&1; cat "$W/http" >>"$O/$n.out" 2>/dev/null
  [[ $end =~ exited\ with\ ([0-9]+) ]] && code=${BASH_REMATCH[1]} || code=$(docker inspect -f '{{if .State.Running}}-{{else}}{{.State.ExitCode}}{{end}}' "rec-$n"); docker rm -fv "rec-$n" >/dev/null
  # not grep -q: it ends at the first match, tr gets SIGPIPE, and with pipefail that is "not found"
  r=FAIL; tr -d '\r' <"$O/$n.out" | grep -E "$pat" >/dev/null && r=PASS
  gzip -9c "$W/t" >"$O/$n.trace.gz"; rm -rf "$W"
  printf 'image\t%s\ndigest\t%s\nresult\t%s\nexit\t%s\ndate\t%s\n' "$img" \
    "$(docker image inspect -f '{{index .RepoDigests 0}}' "$img")" $r "$code" "$(date -u +%F)" >"$O/$n.meta"
  echo "$r $n rc=$code $(($(date +%s) - s))s, $(zcat "$O/$n.trace.gz" | wc -l) calls, $(du -h "$O/$n.trace.gz" | cut -f1)"
  if [ -n "$KEEP" ] && [ $r = PASS ]; then
    L=tests/truth/images/list.tsv; mkdir -p tests/truth/images
    python3 scripts/debug/diverge.py --condense "$O/$n.trace.gz" >tests/truth/images/$n.gz
    if [ $(stat -c %s tests/truth/images/$n.gz) -gt 1000000 ]; then echo "$n: too large to keep"; rm tests/truth/images/$n.gz; continue; fi
    { grep -v "^$n	" $L 2>/dev/null; printf '%s\t%s\t%s\t%s\n' "$n" "$code" "$(date -u +%F)" "$(sed -n 's/^digest\t//p' "$O/$n.meta")"; } | sort >$L.new; mv $L.new $L
  fi
  [ -z "${RMI:-}" ] || [ -n "$had" ] || docker rmi -f "$img" >/dev/null 2>&1
done
exit $rc
