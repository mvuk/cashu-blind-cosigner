#!/usr/bin/env bash
# integration-frost/run-frost-l0.sh: Level 0 (stage0-gate, CMR 2a55c6df…) on a FROST panel, regtest, stock captaind.
#   The co-signer is a t-of-n FROST panel ($QS_CELL, default zkf-on = 2-of-3): every member is its own process
#   running the ZK tier engine (d8af971f, 60,000 WU) and the Groth16 verifier program; the coordinator is
#   untrusted (approve-all pre-check), so every refusal is a member's. Two solo program coins under the gate:
#     tampered  one flipped proof bit: refused by every member asked
#     redirect  bob's valid proof on a payment to evil: refused by every member asked
#     accept    member n down: the other members verify, sign; bob receives (t-of-n still signs)
#     quorum    fewer than t members up: no signature, the wallet's send waits (bark retries); a member back:
#               the same pending send lands
# Prints PASS/FAIL lines; receipt in integration-frost/receipts/frost-l0-<cell>-<ts>.json.
set -uo pipefail
FRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$FRO"; exec nix develop "path:$FRO/nixenv" -c env ZK_IN_NIX=1 bash "$FRO/run-frost-l0.sh" "$@"; }
. "$FRO/env.sh" || exit 1
. "$FRO/lib/runlock.sh"
. "$FRO/lib/prunesrv.sh"
prunesrv_up gate="$ZK/stage0-gate/build/gate.simpl" || { echo "FAIL frost-l0/prunesrv"; exit 1; }
. "$FRO/lib/common.sh" "frost-l0-$QS_CELL"
. "$FRO/lib/frost.sh"
ZKP="python3 $FRO/lib/zkprove.py"
AMOUNT=${L0_AMOUNT:-50000}
GATE_CMR=2a55c6df60d3ea84bf6e5e325e91132a6146c0a57717c51559e8174833948f47
ALL=$(seq -s, 1 "$PANEL_N")
fact engine_zk "$ENGINE_ZK"; fact gate_cmr "$GATE_CMR"; fact panel "{\"t\": $PANEL_T, \"n\": $PANEL_N, \"members\": \"$(cellget "$CELL" members)\"}"
fact cosigner_binary_sha256 "$(shasum -a 256 "$COSIGNER_EXEC" | cut -d' ' -f1)"
for ((i = 1; i <= PANEL_N; i++)); do member "$i" start; done

say "0. wallets: funder, bob, evil; two program wallets (solo keys S' of the panel, under the gate)"
for w in funder bob evil zk zk2; do wallet $w >/dev/null; done
fund funder 600000
b=$(board funder 400000) && fact funder_board "$b"
BOB_ADDR=$(ark_address bob); BOB_SPK=$(sd bob address-script "$BOB_ADDR" | j 'd["vtxo_script_hex"]')
EVIL_ADDR=$(ark_address evil)
PAYOUT=$(btc_address)
position() { cat > "pos-$1.json" <<JSON
{"cosigner": "$COSIGNER_URL", "engine": "$ENGINE_ZK", "program_hex": "$GATE_CMR", "parameters_hex": "$(printf "simplicityos-zk/frost-l0/$1" | xxd -p | tr -d '\n')",
 "recovery": {"address": "$PAYOUT"}, "mode": "solo", "change_policy": "plain", "evidence": {"file": "$RUN_DIR/ev-$1.hex"}}
JSON
	echo 00 > "ev-$1.hex"; }
fundpos() { rm -f "addr-$1"
	sd "$1" receive "pos-$1.json" "addr-$1" --timeout 120 > "recv-$1.json" &
	local pid=$! i
	for ((i = 0; i < 100; i++)); do [[ -s "addr-$1" ]] && break; sleep 0.2; done
	sd funder send "$(cat "addr-$1")" $AMOUNT >/dev/null || { kill $pid 2>/dev/null; return 1; }
	wait $pid && cat "recv-$1.json"; }
# attempt NAME EXPECT WALLET ENVELOPE DEST_ADDR: spend the whole coin; PANEL = what each member did
attempt() { local mk; mk=$(pmark); MARK=$mk; cp "$4" "ev-$3.hex"
	try "$1" "$2" sd "$3" send "$5" $AMOUNT
	PANEL=$(psince "$mk" "$VH"); echo "$PANEL" > "panel-$1.json"; fact "panel_$1" "$PANEL"
	fact "coordinator_said_$1" "$(tail -1 "$CELL_RUN/coordinator.jsonl" | cut -c1-400)"; }

say "1. the app proves its payment: $AMOUNT sat to bob's VTXO script"
if P=$($ZKP l0 "$RUN_DIR/proof-bob" $AMOUNT "$BOB_SPK"); then step prove-payment-to-bob accept accept "$P"; else step prove-payment-to-bob accept refuse "$P"; fi
fact proof_bob "$P"; VH=$(j 'd["outputs_hash"]' <<<"$P")
[[ ${#VH} == 64 ]] || { finish; exit 1; }
$ZKP tamper "$RUN_DIR/proof-bob/envelope.hex" "$RUN_DIR/tampered.hex" >/dev/null

say "2. two coins under the gate, ZK tier, keyed to the panel"
for w in zk zk2; do position $w
	if r=$(fundpos $w); then step fund-$w accept accept "$r"; else step fund-$w accept refuse "$(cat recv-$w.json)"; fi; done
assert_eq "$(spendable zk)" $AMOUNT zk-coin-$AMOUNT

say "3. a wrong proof (one flipped bit), all $PANEL_N members up: refused by every member asked"
attempt tampered-proof refuse zk "$RUN_DIR/tampered.hex" "$BOB_ADDR"
asked=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(k.split("-")[1] for k,v in d.items() if v["ran_verifier"]))' "$PANEL")
(( $(tr ',' '\n' <<<"$asked" | grep -c .) >= PANEL_T )) && members_refused "$PANEL" "$asked" \
	&& step tampered-refused-by-each-member accept accept "asked: $asked" || step tampered-refused-by-each-member accept refuse "$PANEL"
replay_unasked tampered-refused-by-the-unasked-members-too "$MARK" "$RUN_DIR/tampered.hex" "$GATE_CMR"
assert_eq "$(spendable zk)" $AMOUNT zk-coin-unchanged-after-tamper

say "4. redirect: bob's valid proof on a payment to evil: refused by every member asked"
attempt redirect-to-evil refuse zk "$RUN_DIR/proof-bob/envelope.hex" "$EVIL_ADDR"
asked=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(k.split("-")[1] for k,v in d.items() if v["ran_verifier"]))' "$PANEL")
(( $(tr ',' '\n' <<<"$asked" | grep -c .) >= PANEL_T )) && members_refused "$PANEL" "$asked" \
	&& step redirect-refused-by-each-member accept accept "asked: $asked" || step redirect-refused-by-each-member accept refuse "$PANEL"
replay_unasked redirect-refused-by-the-unasked-members-too "$MARK" "$RUN_DIR/proof-bob/envelope.hex" "$GATE_CMR"
assert_eq "$(spendable evil)" 0 evil-got-nothing

say "5. member $PANEL_N down: the valid proof to bob; the remaining members verify and sign"
member "$PANEL_N" stop
attempt valid-proof-member-down accept zk "$RUN_DIR/proof-bob/envelope.hex" "$BOB_ADDR"
signers=$(panel_signers 2>/dev/null); fact signers_member_down "$signers"
asked=$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(k.split("-")[1] for k,v in d.items() if v["ran_verifier"]))' "$PANEL")
(( $(tr ',' '\n' <<<"$asked" | grep -c .) >= PANEL_T )) && members_accepted "$PANEL" "$asked" && [[ ",$(silent_members "$PANEL")," == *",$PANEL_N,"* ]] \
	&& step signed-without-member-$PANEL_N accept accept "verified + signed: $asked; silent: $(silent_members "$PANEL"); signers $signers" \
	|| step signed-without-member-$PANEL_N accept refuse "$PANEL"
python3 - "$PANEL" "$VH" > bound.txt <<'PY'
import json, sys
d = json.loads(sys.argv[1]); vs = [v for m in d.values() for v in m["views"]]
print(json.dumps({"views": len(vs), "all_accept_and_bound": bool(vs) and all(v["verdict"]["accept"] and v["outputs_hash"] == sys.argv[2] for v in vs),
                  "cost_mwu": sorted({v["verdict"].get("cost_mwu") for v in vs}), "engine_ms": [v["ms"] for v in vs]}))
PY
grep -q '"all_accept_and_bound": true' bound.txt && step members-judged-the-bound-view accept accept "$(cat bound.txt)" || step members-judged-the-bound-view accept refuse "$(cat bound.txt)"
assert_eq "$(spendable bob)" $AMOUNT bob-received-$AMOUNT
assert_eq "$(spendable zk)" 0 zk-coin-spent

say "6. fewer than t members up ($(( PANEL_T - 1 )) of $PANEL_N): no signature; the wallet's send waits"
for ((i = PANEL_T; i < PANEL_N; i++)); do member "$i" stop; done
mk=$(pmark); cmark=$(wc -l < "$CELL_RUN/coordinator.jsonl"); cp "$RUN_DIR/proof-bob/envelope.hex" ev-zk2.hex
( sd zk2 send "$BOB_ADDR" $AMOUNT > send-zk2.out 2>&1; echo $? > send-zk2.rc ) &
SENDPID=$!
sleep ${WAIT_S:-20}
below=$(tail -n +$(( cmark + 1 )) "$CELL_RUN/coordinator.jsonl" | grep -c "below threshold")
fact below_quorum_coordinator "$(tail -n +$(( cmark + 1 )) "$CELL_RUN/coordinator.jsonl" | tail -1 | cut -c1-300)"
[[ ! -f send-zk2.rc ]] && kill -0 $SENDPID 2>/dev/null && (( below > 0 )) \
	&& step below-quorum-send-waits accept accept "after ${WAIT_S:-20}s: still pending, coordinator answered 'below threshold' $below times" \
	|| step below-quorum-send-waits accept refuse "rc=$(cat send-zk2.rc 2>/dev/null) below=$below"
assert_eq "$(spendable bob)" $AMOUNT bob-unchanged-below-quorum

say "7. one member back (t up): the SAME pending send lands"
member "$PANEL_N" start
for ((k = 0; k < 300; k++)); do [[ -f send-zk2.rc ]] && break; sleep 1; done
wait $SENDPID 2>/dev/null
PANEL=$(psince "$mk" "$VH"); fact panel_quorum_restored "$PANEL"
[[ "$(cat send-zk2.rc 2>/dev/null)" == 0 ]] && step pending-send-completed-after-quorum accept accept "after ${k}s: $(tail -1 send-zk2.out | cut -c1-200)" \
	|| step pending-send-completed-after-quorum accept refuse "$(tail -3 send-zk2.out)"
fact signers_quorum_restored "$(panel_signers 2>/dev/null)"
assert_eq "$(spendable bob)" $(( 2 * AMOUNT )) bob-received-second-$AMOUNT
assert_eq "$(spendable zk2)" 0 zk2-coin-spent
for ((i = 1; i <= PANEL_N; i++)); do member "$i" start; done
finish
