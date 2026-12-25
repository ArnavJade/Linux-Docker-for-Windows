#!/bin/bash
# State and results of the CI runs of a commit, without a login (60 requests an hour!).
#   scripts/dev/ci-results.sh [COMMIT]      states only, 1 request
#   scripts/dev/ci-results.sh COMMIT OUT SUITE   all annotations of one workflow run to OUT/<job>.txt, 1 request per job.
#     SUITE is the last column of the states: two runs of one commit have jobs of the same name.
api=https://api.github.com/repos/ArnavJade/Linux-Docker-for-Windows
sha=$(git rev-parse "${1:-HEAD}")
jobs=$(curl -sf "$api/commits/$sha/check-runs?per_page=100" | python -c '
import json, sys
for c in json.load(sys.stdin)["check_runs"]: print(c["id"], c["status"], c["conclusion"], c["name"].replace(" ", "_"), c["check_suite"]["id"])' | tr -d '\r')
echo "$jobs"
[ -n "$2" ] || exit 0
mkdir -p "$2"
while read -r id _ _ name _; do
  curl -sf "$api/check-runs/$id/annotations?per_page=100" | python -c '
import json, sys
sys.stdout.reconfigure(encoding="utf-8", newline="\n")
for a in json.load(sys.stdin): print("=====", a["annotation_level"], a["title"]); print(a["message"])' >"$2/$name.txt"
done < <(grep -- " ${3:?which SUITE}\$" <<<"$jobs")
