#!/bin/bash
# The tests of sweep.sh that TEXT asks for: "[sweep: NAME...]", or only the names. Fails if there
# are none, more than 20 or an unknown one: without names, sweep.sh would run all of them.
# Usage: scripts/ci/sweep-names.sh TEXT
cd "$(dirname "$0")/../.." || exit 1
[[ $1 =~ \[sweep:\ ([^]]*)\] ]] && set -- "${BASH_REMATCH[1]}"
read -r -d '' -a names <<<"$1"
[ ${#names[@]} -ge 1 ] && [ ${#names[@]} -le 20 ] || { echo "1 to 20 tests, not ${#names[@]}" >&2; exit 1; }
for n in "${names[@]}"; do
  [[ $n =~ ^[a-z0-9]+$ ]] && grep -q "^$n|" scripts/ci/sweep.sh || { echo "no test '$n' in sweep.sh" >&2; exit 1; }
done
echo "${names[@]}"
