#!/usr/bin/env bash
# route/run-m1-ark.sh: M1 on Ark (m1_ark.py) on a FRESH route stack (the reserve record and wallets reset), with the
# co-signer's dev clock. Stops the co-signer and captaind for the recovery exit; route/down.sh afterwards.
set -uo pipefail
ROUTE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$ROUTE"; exec nix develop "path:$ROUTE/../../../integration/nixenv" -c env ZK_IN_NIX=1 bash "$ROUTE/run-m1-ark.sh" "$@"; }
export ZK_RESERVE_DEV_CLOCK=1 BLINDPAY_BACKEND=ark
. "$ROUTE/env.sh" || exit 1
. "$ROUTE/lib/prunesrv.sh"
# a new reserve for this run (old state kept aside)
[[ -d "$ROUTE/build/ark-reserve" ]] && mv "$ROUTE/build/ark-reserve" "$ROUTE/build/ark-reserve.$(date +%s)"
mkdir -p "$ROUTE/build/ark-reserve"
python3 "$ROUTE/blindpay.py" setup >/dev/null 2>&1
if [[ -f "$ROUTE/build/ark-reserve/prunesrv.json" ]]; then
	args=$(python3 -c 'import json,sys; print(" ".join(f"{k}={v}" for k, v in json.load(open(sys.argv[1])).items()))' "$ROUTE/build/ark-reserve/prunesrv.json")
	prunesrv_up $args || { echo "FAIL m1-ark: prunesrv"; exit 1; }
fi
BLINDPAY_BACKEND=ark python3 "$ROUTE/m1_ark.py"
