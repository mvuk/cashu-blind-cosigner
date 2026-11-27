#!/usr/bin/env bash
# integration/down.sh [--wipe]: stop everything integration/up.sh started (only the PIDs it recorded
# under build/shepherd/.quickstart/run/pids). --wipe deletes chain/server/wallet state too.
set -uo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/down.sh" "$@"; }
. "$INT/env.sh" --no-stack
. "$INT/lib/runlock.sh"   # never tear down under a running integration script
. "$INT/lib/prunesrv.sh"; prunesrv_down
for c in zk-off; do "$HARNESS/cell.sh" "$c" down 2>/dev/null || true; done
(cd "$INT/build/shepherd" && ./quickstart/down.sh "$@")
left=$(pgrep -fl "$INT/build" || true)
[[ -z "$left" ]] && echo "PASS down: nothing left running" || { echo "FAIL down: still running:"; echo "$left"; }
