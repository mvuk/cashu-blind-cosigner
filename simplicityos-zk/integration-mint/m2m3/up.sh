#!/usr/bin/env bash
# m2m3/up.sh: the CDK mint (cdk-mintd, cashu-simplicityos' build, gRPC processor backend) on 19860 and
# zk_arkoor_processor on 19850, in front of M1's blind reserve (integration-mint/blindpay.sh). Regtest only.
# Needs M1's stack (integration-mint/up.sh). A fresh run dir each time: run/current -> run/<ts>.
set -uo pipefail
M2M3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ZK="$(cd "$M2M3/../.." && pwd)"   # ~/simplicityos-zk on the Mac
[[ -n "${ZK_IN_NIX:-}" ]] || exec nix develop "path:$ZK/integration/nixenv" -c env ZK_IN_NIX=1 bash "$0" "$@"
export BLINDPAY=${BLINDPAY:-$ZK/integration-mint/blindpay.sh}
[[ -x "$BLINDPAY" ]] || { echo "FAIL up: no $BLINDPAY (M1)"; exit 1; }
curl -s -o /dev/null http://127.0.0.1:19810/ || env -u ZK_IN_NIX "$ZK/integration-mint/up.sh" | tail -1   # M1's stack (co-signer stopped by run-m1.sh)
curl -s -o /dev/null http://127.0.0.1:19810/ || { echo "FAIL up: the reserve co-signer (19810) is down"; exit 1; }
"$M2M3/bp.sh" address >/dev/null 2>&1 || { echo "FAIL up: blind reserve stack down ($BLINDPAY address)"; exit 1; }
[[ -f "$M2M3/run/mint.pid" ]] && kill -0 "$(cat "$M2M3/run/mint.pid")" 2>/dev/null && { echo "PASS up: already running"; exit 0; }
export RUN_DIR=$M2M3/run/$(date +%Y%m%d-%H%M%S); mkdir -p "$RUN_DIR/wallets"
ln -sfn "$RUN_DIR" "$M2M3/run/current"
# a fresh reserve of our own (integration-mint/build/<name>/): policy C, genesis window state, registered with the co-signer
export BLINDPAY_RESERVE=m2m3-$(basename "$RUN_DIR"); echo "$BLINDPAY_RESERVE" > "$RUN_DIR/reserve.name"
"$M2M3/bp.sh" setup > "$RUN_DIR/reserve-setup.json" 2>>"$RUN_DIR/blindpay-setup.stderr" || { echo "FAIL up: blindpay setup: $(tail -c 300 "$RUN_DIR/reserve-setup.json")"; exit 1; }
. "$M2M3/lib-mint.sh"
if mint_up; then echo "PASS up: mint $MINT (methods $(curl -s "$MINT/v1/info" | python3 -c 'import json,sys; print([m["method"] for m in json.load(sys.stdin)["nuts"]["4"]["methods"]])')), processor 127.0.0.1:$PPORT, run $RUN_DIR"
else echo "FAIL up: $(tail -3 "$RUN_DIR/mint.log")"; mint_down; exit 1; fi
