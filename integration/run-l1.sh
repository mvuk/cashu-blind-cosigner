#!/usr/bin/env bash
# integration/run-l1.sh: Level 1 (universal policy circuit) on the regtest Ark.
#   ONE circuit, ONE verifying key; each app's policy (cap, allowed destination, salt) is private and only
#   its salted commitment C is pinned in the verifier program. Two apps, real VTXOs:
#     cashu_melt  a mint reserve that may only melt to its Lightning gateway, <= 200,000 sat
#     payroll     a payroll coin that may only pay employee-7, <= 50,000 sat
#   Shows: the two programs differ only in the pinned C; each spend is co-signed with a proof; a redirect
#   is refused; one app's proof can't spend the other's coin; an over-cap payout has no proof (and its
#   best available evidence is refused); the policy secrets never reach the co-signer.
# Prints PASS/FAIL lines; receipt in integration/receipts/l1-<ts>.json.
set -uo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/run-l1.sh" "$@"; }
. "$INT/env.sh" || exit 1
. "$INT/lib/runlock.sh"
. "$INT/lib/prunesrv.sh"
. "$INT/lib/common.sh" l1
ZKP="python3 $INT/lib/zkprove.py"
fact engine_zk "$ENGINE_ZK"

say "0. wallets: funder, gateway (the mint's LN gateway), employee, evil; three program wallets"
for w in funder gateway employee evil cashu payroll payover; do wallet $w >/dev/null; done
fund funder 600000
b=$(board funder 400000) && fact funder_board "$b"
addr_spk() { local a; a=$(ark_address "$1"); echo "$a $(sd "$1" address-script "$a" | j 'd["vtxo_script_hex"]')"; }
read GW_ADDR GW_SPK < <(addr_spk gateway); read EMP_ADDR EMP_SPK < <(addr_spk employee); read EVIL_ADDR EVIL_SPK < <(addr_spk evil)
fact destinations "{\"gateway\": \"$GW_SPK\", \"employee\": \"$EMP_SPK\", \"evil\": \"$EVIL_SPK\"}"

say "1. the apps' private policies; their salted commitments C pinned into the ONE verifier"
$ZKP l1-policy "$RUN_DIR/pol-cashu" cashu_melt 200000 "$GW_SPK" "cashu salt $RUN_DIR" > pol-cashu.out
$ZKP l1-policy "$RUN_DIR/pol-payroll" payroll 50000 "$EMP_SPK" "payroll salt $RUN_DIR" > pol-payroll.out
fact policy_cashu_public "$(cat pol-cashu.out)"; fact policy_payroll_public "$(cat pol-payroll.out)"
d=$(diff "$RUN_DIR/pol-cashu/cashu_melt.simpl" "$RUN_DIR/pol-payroll/payroll.simpl" | grep -c '^<')
[[ "$d" == 1 ]] && step verifiers-differ-only-in-C accept accept "1 line differs: $(diff "$RUN_DIR/pol-cashu/cashu_melt.simpl" "$RUN_DIR/pol-payroll/payroll.simpl" | grep '^[<>]' | cut -c1-110 | tr '\n' ' ')" \
	|| step verifiers-differ-only-in-C accept refuse "$d lines differ"
prunesrv_up cashu_melt="$RUN_DIR/pol-cashu/cashu_melt.simpl" payroll="$RUN_DIR/pol-payroll/payroll.simpl" || { step prunesrv accept refuse "prunesrv"; finish; exit 1; }

say "2. each app proves its payment (207,879 constraints each)"
if P=$($ZKP l1 "$RUN_DIR/proof-cashu" "$RUN_DIR/pol-cashu" 150000 "$GW_SPK"); then step prove-cashu-melt-150000 accept accept "$P"; else step prove-cashu-melt-150000 accept refuse "$P"; fi
fact proof_cashu "$P"; CASHU_CMR=$(j 'd["cmr"]' <<<"$P"); CASHU_VH=$(j 'd["outputs_hash"]' <<<"$P")
if P=$($ZKP l1 "$RUN_DIR/proof-payroll" "$RUN_DIR/pol-payroll" 40000 "$EMP_SPK"); then step prove-payroll-40000 accept accept "$P"; else step prove-payroll-40000 accept refuse "$P"; fi
fact proof_payroll "$P"; PAY_CMR=$(j 'd["cmr"]' <<<"$P"); PAY_VH=$(j 'd["outputs_hash"]' <<<"$P")
python3 - "$RUN_DIR/proof-cashu/meta.json" "$RUN_DIR/proof-payroll/meta.json" > alike.json <<'PY'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:3])
print(json.dumps({"cmr": [a["cmr"], b["cmr"]], "cost_mwu": [a["cost_mwu"], b["cost_mwu"]], "prog_bytes": [a["prog_bytes"], b["prog_bytes"]],
                  "wit_bytes": [a["wit_bytes"], b["wit_bytes"]], "same_cost_and_witness_size": a["cost_mwu"] == b["cost_mwu"] and a["wit_bytes"] == b["wit_bytes"]}))
PY
grep -q '"same_cost_and_witness_size": true' alike.json && step two-apps-look-alike accept accept "$(cat alike.json)" || step two-apps-look-alike accept refuse "$(cat alike.json)"
fact two_apps "$(cat alike.json)"
if P=$($ZKP l1 "$RUN_DIR/proof-payover" "$RUN_DIR/pol-payroll" 60000 "$EMP_SPK"); then step over-cap-cannot-be-proven refuse accept "$P"; else step over-cap-cannot-be-proven refuse refuse "$P"; fi
fact proof_payroll_over "$P"

[[ ${#CASHU_CMR} == 64 && ${#PAY_CMR} == 64 ]] || { step proofs-present accept refuse "a proof failed: no CMR to commit the coins to"; finish; exit 1; }
PAYOUT=$(btc_address)
position() { # WALLET CMR
	cat > "pos-$1.json" <<JSON
{"cosigner": "$COSIGNER_URL", "engine": "$ENGINE_ZK", "program_hex": "$2", "parameters_hex": "$(printf "simplicityos-zk/l1/$1" | xxd -p | tr -d '\n')",
 "recovery": {"address": "$PAYOUT"}, "mode": "solo", "change_policy": "plain", "evidence": {"file": "$RUN_DIR/ev-$1.hex"}}
JSON
	echo 00 > "ev-$1.hex"; }
fundpos() { # WALLET AMOUNT
	rm -f "addr-$1"
	sd "$1" receive "pos-$1.json" "addr-$1" --timeout 120 > "recv-$1.json" &
	local pid=$! i
	for ((i = 0; i < 100; i++)); do [[ -s "addr-$1" ]] && break; sleep 0.2; done
	sd funder send "$(cat "addr-$1")" "$2" >/dev/null || { kill $pid 2>/dev/null; return 1; }
	wait $pid && cat "recv-$1.json"; }
attempt() { # NAME EXPECT WALLET ENVELOPE DEST_ADDR AMOUNT [VH]
	local m; m=$(views_mark); cp "$4" "ev-$3.hex"
	try "$1" "$2" sd "$3" send "$5" "$6"
	views_since "$m" | python3 "$INT/lib/views.py" ${7:+--expect-vh $7} > "views-$1.json"
	fact "views_$1" "$(cat "views-$1.json")"
	fact "cosigner_said_$1" "$(tail -1 "$CELL_RUN/cosigner.jsonl" | j 'd.get("error") or d.get("op") or d' 2>/dev/null)"; }

say "3. three coins under the ZK tier: cashu (150,000), payroll (40,000), payroll-over (60,000)"
position cashu "$CASHU_CMR"; position payroll "$PAY_CMR"; position payover "$PAY_CMR"
for c in "cashu 150000" "payroll 40000" "payover 60000"; do set -- $c
	if r=$(fundpos $1 $2); then step fund-$1-$2 accept accept "$r"; else step fund-$1-$2 accept refuse "$(cat recv-$1.json)"; fi; done

say "4. cashu_melt: redirect to evil refused; melt to the gateway co-signed"
attempt cashu-redirect-to-evil refuse cashu "$RUN_DIR/proof-cashu/envelope.hex" "$EVIL_ADDR" 150000 "$CASHU_VH"
attempt cashu-melt-to-gateway accept cashu "$RUN_DIR/proof-cashu/envelope.hex" "$GW_ADDR" 150000 "$CASHU_VH"
assert_eq "$(spendable gateway)" 150000 gateway-received-150000

say "5. payroll: the cashu app's proof can't spend a payroll coin (C is pinned); the payroll proof can"
attempt cashu-proof-on-payroll-coin refuse payroll "$RUN_DIR/proof-cashu/envelope.hex" "$EMP_ADDR" 40000
attempt payroll-to-employee accept payroll "$RUN_DIR/proof-payroll/envelope.hex" "$EMP_ADDR" 40000 "$PAY_VH"
assert_eq "$(spendable employee)" 40000 employee-received-40000

say "6. over cap: 60,000 > 50,000 has no proof; the best evidence the spender has (the 40,000 proof) is refused"
attempt over-cap-payout refuse payover "$RUN_DIR/proof-payroll/envelope.hex" "$EMP_ADDR" 60000 "$PAY_VH"
assert_eq "$(spendable payover)" 60000 payover-coin-unchanged
assert_eq "$(spendable employee)" 40000 employee-still-40000

say "7. blindness: the policy secrets are in nothing the co-signer received"
for a in cashu:cashu-melt-to-gateway payroll:payroll-to-employee; do app=${a%%:*}; run=${a#*:}
	s=$(python3 "$INT/lib/blindscan.py" "$RUN_DIR/pol-$app/policy.json" "$RUN_DIR/proof-$app/envelope.hex" "views-$run.json")
	grep -q '"blind": true' <<<"$s" && step policy-secret-$app accept accept "$s" || step policy-secret-$app accept refuse "$s"
	fact blindscan_$app "$s"; done
finish
