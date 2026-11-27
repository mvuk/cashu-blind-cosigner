#!/usr/bin/env bash
# route/down.sh [--wipe]: stop everything route/up.sh started (and the route's prunesrv).
set -uo pipefail
ROUTE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$ROUTE"; exec nix develop "path:$ROUTE/../../../integration/nixenv" -c env ZK_IN_NIX=1 bash "$ROUTE/down.sh" "$@"; }
. "$ROUTE/env.sh" --no-stack
. "$ROUTE/lib/prunesrv.sh"; prunesrv_down
"$HARNESS/cell.sh" zk-off down 2>/dev/null || true
(cd "$ROUTE/build/shepherd" && ./quickstart/down.sh "$@")
left=$(pgrep -fl "$ROUTE/build" || true)
[[ -z "$left" ]] && echo "PASS down: nothing left running" || { echo "FAIL down: still running:"; echo "$left"; }
