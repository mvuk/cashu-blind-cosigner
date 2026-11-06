#!/usr/bin/env bash
# integration/run-l0.sh: Level 0 (stage0-gate) on the regtest Ark, real VTXOs, real co-signer, stock captaind.
#   A solo program key S' whose program is the Groth16 gate (CMR 2a55c6df…, a*b=c bound to outputs_hash),
#   funded by an arkoor payment, then spent:
#     ceiling   the same program under the STOCK 🌸 engine (40,000 WU): refused, over budget
#     tampered  a proof with one flipped bit: refused
#     redirect  the valid proof for the payment to bob, on a payment to evil: refused
#     accept    the valid proof for the payment to bob: co-signed, bob receives
#   The proof is made for the transaction the co-signer's engine evaluates: the logical view of the
#   arkoor spend (one output: amount -> bob's VTXO script), see lib/zkprove.py.
# Prints PASS/FAIL lines; receipt in integration/receipts/l0-<ts>.json.
set -uo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/run-l0.sh" "$@"; }
. "$INT/env.sh" || exit 1
. "$INT/lib/runlock.sh"
. "$INT/lib/prunesrv.sh"
prunesrv_up gate="$ZK/stage0-gate/build/gate.simpl" || { echo "FAIL l0/prunesrv"; exit 1; }
. "$INT/lib/common.sh" l0
ZKP="python3 $INT/lib/zkprove.py"
AMOUNT=${L0_AMOUNT:-50000}
GATE_CMR=2a55c6df60d3ea84bf6e5e325e91132a6146c0a57717c51559e8174833948f47
fact engine_zk "$ENGINE_ZK"; fact engine_stock "$ENGINE_STOCK"; fact gate_cmr "$GATE_CMR"

say "0. wallets: funder, bob, evil (plain); two program wallets (solo keys S' under the gate)"
for w in funder bob evil zk stock; do wallet $w >/dev/null; done
fund funder 600000
b=$(board funder 400000) && fact funder_board "$b"
BOB_ADDR=$(ark_address bob); BOB_SPK=$(sd bob address-script "$BOB_ADDR" | j 'd["vtxo_script_hex"]')
EVIL_ADDR=$(ark_address evil); EVIL_SPK=$(sd evil address-script "$EVIL_ADDR" | j 'd["vtxo_script_hex"]')
fact bob "{\"address\": \"$BOB_ADDR\", \"vtxo_spk\": \"$BOB_SPK\"}"; fact evil "{\"address\": \"$EVIL_ADDR\", \"vtxo_spk\": \"$EVIL_SPK\"}"
PAYOUT=$(btc_address)
position() { # WALLET ENGINE: the program file (solo key, full-amount spends, no change)
	cat > "pos-$1.json" <<JSON
{"cosigner": "$COSIGNER_URL", "engine": "$2", "program_hex": "$GATE_CMR", "parameters_hex": "$(printf "simplicityos-zk/l0/$1" | xxd -p | tr -d '\n')",
 "recovery": {"address": "$PAYOUT"}, "mode": "solo", "change_policy": "plain", "evidence": {"file": "$RUN_DIR/ev-$1.hex"}}
JSON
	echo 00 > "ev-$1.hex"; }
fundpos() { # WALLET: fund its solo key by an arkoor payment of AMOUNT from funder
	rm -f "addr-$1"
	sd "$1" receive "pos-$1.json" "addr-$1" --timeout 120 > "recv-$1.json" &
	local pid=$! i
	for ((i = 0; i < 100; i++)); do [[ -s "addr-$1" ]] && break; sleep 0.2; done
	sd funder send "$(cat "addr-$1")" $AMOUNT >/dev/null || { kill $pid 2>/dev/null; return 1; }
	wait $pid && cat "recv-$1.json"; }
attempt() { # NAME EXPECT WALLET ENVELOPE DEST_ADDR [VH]: spend the whole coin with this evidence; record the views
	local m; m=$(views_mark); cp "$4" "ev-$3.hex"
	try "$1" "$2" sd "$3" send "$5" $AMOUNT
	views_since "$m" | python3 "$INT/lib/views.py" ${6:+--expect-vh $6} > "views-$1.json"
	fact "views_$1" "$(cat "views-$1.json")"
	fact "cosigner_said_$1" "$(tail -1 "$CELL_RUN/cosigner.jsonl" | j 'd.get("error") or d.get("op") or d' 2>/dev/null)"; }

say "1. the app proves its payment: $AMOUNT sat to bob's VTXO script (the logical view's only output)"
if P=$($ZKP l0 "$RUN_DIR/proof-bob" $AMOUNT "$BOB_SPK"); then step prove-payment-to-bob accept accept "$P"; else step prove-payment-to-bob accept refuse "$P"; fi
fact proof_bob "$P"
VH=$(j 'd["outputs_hash"]' <<<"$P")
[[ ${#VH} == 64 ]] || { finish; exit 1; }
$ZKP tamper "$RUN_DIR/proof-bob/envelope.hex" "$RUN_DIR/tampered.hex" >/dev/null

say "2. ceiling: the gate under the STOCK 🌸 engine (40,000 WU)"
position stock "$ENGINE_STOCK"
if r=$(fundpos stock); then step fund-stock-key accept accept "$r"; else step fund-stock-key accept refuse "$(cat recv-stock.json)"; fi
attempt stock-engine-ceiling refuse stock "$RUN_DIR/proof-bob/envelope.hex" "$BOB_ADDR"
grep -qi "budget\|ceiling" <<<"$OUT" && step ceiling-is-the-reason accept accept "$OUT" || step ceiling-is-the-reason accept refuse "$OUT"

say "3. the gate under the ZK tier engine (60,000 WU): funded by a real arkoor payment"
position zk "$ENGINE_ZK"
if r=$(fundpos zk); then step fund-zk-key accept accept "$r"; else step fund-zk-key accept refuse "$(cat recv-zk.json)"; fi
assert_eq "$(spendable zk)" $AMOUNT zk-coin-$AMOUNT

say "4. a wrong proof (one flipped bit): refused"
attempt tampered-proof refuse zk "$RUN_DIR/tampered.hex" "$BOB_ADDR" "$VH"
assert_eq "$(spendable zk)" $AMOUNT zk-coin-unchanged-after-tamper

say "5. redirected outputs: bob's valid proof on a payment to evil: refused"
attempt redirect-to-evil refuse zk "$RUN_DIR/proof-bob/envelope.hex" "$EVIL_ADDR" "$VH"
assert_eq "$(spendable zk)" $AMOUNT zk-coin-unchanged-after-redirect
assert_eq "$(spendable evil)" 0 evil-got-nothing

say "6. the valid proof for the payment to bob: co-signed, bob receives"
attempt valid-proof-to-bob accept zk "$RUN_DIR/proof-bob/envelope.hex" "$BOB_ADDR" "$VH"
assert_eq "$(spendable bob)" $AMOUNT bob-received-$AMOUNT
assert_eq "$(spendable zk)" 0 zk-coin-spent
python3 - "$RUN_DIR/views-valid-proof-to-bob.json" "$VH" > bound.txt <<'PY'
import json, sys
v = json.load(open(sys.argv[1]))
ok = bool(v) and all(x['verdict']['accept'] and x['outputs_hash'] == sys.argv[2] and x['kind'] == 'Logical' for x in v)
print(json.dumps({"views": len(v), "all_logical_accept_and_bound": ok, "cost_mwu": sorted({x['verdict'].get('cost_mwu') for x in v}),
                  "engine_ms": [x['ms'] for x in v], "outputs": v[0]['outputs'] if v else None}))
PY
grep -q '"all_logical_accept_and_bound": true' bound.txt && step engine-judged-the-bound-view accept accept "$(cat bound.txt)" || step engine-judged-the-bound-view accept refuse "$(cat bound.txt)"
fact accept_views "$(cat bound.txt)"
finish
