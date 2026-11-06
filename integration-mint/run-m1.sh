#!/usr/bin/env bash
# integration-mint/run-m1.sh: M1-ZK (cashu-simplicityos DEMOS.md M1, 11 steps + checks) on regtest. Restarts the reserve
# co-signer with its dev clock (synthetic times, as the plain M1), stops it for the recovery exit, then brings it back
# up WITHOUT the dev clock. Prints PASS/FAIL lines; receipt in receipts/m1-<ts>.json.
IM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$IM/.." && exec nix develop -c env ZK_IN_NIX=1 bash "$IM/run-m1.sh" "$@"; }
. "$IM/env.sh"
BCLI getblockcount >/dev/null 2>&1 || { echo "FAIL m1: stack down (run up.sh)"; exit 1; }
cosigner_down; cosigner_up 1 || { echo "FAIL m1: co-signer"; exit 1; }
python3 "$IM/m1.py"; rc=$?
cosigner_down; cosigner_up 0 >/dev/null
exit $rc
