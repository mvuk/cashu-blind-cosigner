#!/usr/bin/env bash
# integration-frost/down.sh [--wipe]: stop everything integration-frost started (its recorded PIDs only).
set -uo pipefail
FRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$FRO"; exec nix develop "path:$FRO/nixenv" -c env ZK_IN_NIX=1 bash "$FRO/down.sh" "$@"; }
. "$FRO/env.sh" --no-stack
. "$FRO/lib/prunesrv.sh"; prunesrv_down
for c in zkf-on zkf-on-3of5; do "$HARNESS/cell.sh" "$c" down 2>/dev/null || true; done
(cd "$FRO/build/shepherd" && ./quickstart/down.sh "$@")
left=$(pgrep -fl "$FRO/build" || true)
[[ -z "$left" ]] && echo "PASS down: nothing left running" || { echo "FAIL down: still running:"; echo "$left"; }
