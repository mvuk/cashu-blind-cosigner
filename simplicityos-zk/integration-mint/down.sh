#!/usr/bin/env bash
# integration-mint/down.sh [--wipe]: stop what up.sh started (recorded PIDs only).
IM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$IM/.." && exec nix develop -c env ZK_IN_NIX=1 bash "$IM/down.sh" "$@"; }
. "$IM/env.sh"
cosigner_down
[[ -f $PIDS/prunesrv ]] && kill "$(cat $PIDS/prunesrv)" 2>/dev/null; rm -f "$PIDS/prunesrv"
BCLI stop >/dev/null 2>&1; for i in $(seq 40); do pgrep -f "$BTC_DIR" >/dev/null || break; sleep 0.5; done
[[ "${1:-}" == --wipe ]] && rm -rf "$BTC_DIR" "$IM/build/cosigner" "$IM/build/reserve" "$IM/build/m1" "$IM/build/cosigner-received.jsonl"
left=$(pgrep -fl "$IM/build|$IM/cosignerd|prunesrv 19820" || true)
[[ -z "$left" ]] && echo "PASS down: nothing left running" || { echo "FAIL down: still running:"; echo "$left"; }
