#!/usr/bin/env bash
# m2m3/run-stub.sh: the CDK side against stub_blindpay.py (no Ark, no proofs). Plumbing check only:
# pending melts, Paid/Failed events, ecash kept on refusal, liabilities from the mint DB.
set -uo pipefail
M2M3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ZK="$(cd "$M2M3/../.." && pwd)"   # ~/simplicityos-zk on the Mac
[[ -n "${ZK_IN_NIX:-}" ]] || exec nix develop "path:$ZK/integration/nixenv" -c env ZK_IN_NIX=1 bash "$0" "$@"
export RUN_DIR=$M2M3/run/stub-$(date +%Y%m%d-%H%M%S); mkdir -p "$RUN_DIR/wallets"
export STUB_DIR=$RUN_DIR/stub STUB_Q_KEY=$RUN_DIR/q.key BLINDPAY=$M2M3/stub_blindpay.py; touch "$STUB_Q_KEY"
. "$M2M3/lib-mint.sh"; trap mint_down EXIT
n=0; ok=0
chk() { n=$((n+1)); if [[ "$2" == "$3" ]]; then ok=$((ok+1)); echo "PASS $1 ($2)"; else echo "FAIL $1: got '$2' want '$3'"; fi; }
mint_up || { echo "FAIL mint-up"; tail "$RUN_DIR/mint.log"; exit 1; }
printf "#!/bin/sh\nexec \"%s\" send \"\$1\" \"\$2\" >/dev/null\n" "$BLINDPAY" > "$RUN_DIR/pay.sh"; chmod +x "$RUN_DIR/pay.sh"
bal() { "$BLINDPAY" balance "$1" | jq1 'd["spendable_sat"]'; }
chk mint-400k "$(cashu mint 400000 --pay "$RUN_DIR/pay.sh" | jq1 'd.get("minted_sat")')" 400000
chk melt-100k "$(cashu melt bob 100000 | jq1 'd.get("state")')" Paid
chk bob-100k "$(bal bob)" 100000
chk alice-300k "$(cashu balance | jq1 'd["balance_sat"]')" 300000
OUT=$(cashu melt bob 250000); echo "  $OUT" | cut -c1-200
chk over-cap-not-paid "$(echo "$OUT" | jq1 'd.get("state","failed")')" failed
chk alice-kept "$(cashu balance | jq1 'd["balance_sat"]')" 300000
chk melt-150k "$(cashu melt bob 150000 | jq1 'd.get("state")')" Paid
OUT=$(cashu melt bob 100000); chk over-window-not-paid "$(echo "$OUT" | jq1 'd.get("state","failed")')" failed
chk alice-150k "$(cashu balance | jq1 'd["balance_sat"]')" 150000
chk liab-db "$(mint_liab)" 150000
chk reserve-150k "$(bal reserve)" 150000
echo "RESULT $ok/$n (stub)"
