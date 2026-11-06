#!/usr/bin/env bash
# integration-frost/run-frost-l1.sh: Level 1 (universal policy circuit, ONE verifying key) on a FROST panel, regtest.
#   Every member of the $QS_CELL panel (default zkf-on, 2-of-3) runs the ZK tier engine and the universal
#   verifier with the app's salted policy commitment C pinned; the coordinator is untrusted (approve-all).
#     cashu_melt  may only melt to its gateway, <= 200,000      payroll  may only pay employee-7, <= 50,000
#   redirect / cross-app proof: refused by every member asked; valid spends: each signer verifies, signs, lands
#   (payroll signed with member 1 down: another t-subset); over-cap: no proof, best evidence refused;
#   the policy secrets are in nothing any member received.
# Prints PASS/FAIL lines; receipt in integration-frost/receipts/frost-l1-<cell>-<ts>.json.
set -uo pipefail
FRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$FRO"; exec nix develop "path:$FRO/nixenv" -c env ZK_IN_NIX=1 bash "$FRO/run-frost-l1.sh" "$@"; }
. "$FRO/env.sh" || exit 1
. "$FRO/lib/runlock.sh"
. "$FRO/lib/prunesrv.sh"
. "$FRO/lib/common.sh" "frost-l1-$QS_CELL"
. "$FRO/lib/frost.sh"
ZKP="python3 $FRO/lib/zkprove.py"
fact engine_zk "$ENGINE_ZK"; fact panel "{\"t\": $PANEL_T, \"n\": $PANEL_N, \"members\": \"$(cellget "$CELL" members)\"}"
fact cosigner_binary_sha256 "$(shasum -a 256 "$COSIGNER_EXEC" | cut -d' ' -f1)"
for ((i = 1; i <= PANEL_N; i++)); do member "$i" start; done
asked_of() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(",".join(k.split("-")[1] for k,v in d.items() if v["ran_verifier"]))' "$1"; }
refused_by_each() { # NAME: every asked member (>= t of them) ran its verifier and refused
	local a; a=$(asked_of "$PANEL")
	(( $(tr ',' '\n' <<<"$a" | grep -c .) >= PANEL_T )) && members_refused "$PANEL" "$a" \
		&& step "$1" accept accept "asked: $a" || step "$1" accept refuse "$PANEL"; }
accepted_by_signers() { local a; a=$(asked_of "$PANEL")
	members_accepted "$PANEL" "$a" && step "$1" accept accept "verified + signed: $a; silent: $(silent_members "$PANEL")" || step "$1" accept refuse "$PANEL"; }

say "0. wallets: funder, gateway, employee, evil; three program wallets"
for w in funder gateway employee evil cashu payroll payover; do wallet $w >/dev/null; done
fund funder 600000
b=$(board funder 400000) && fact funder_board "$b"
addr_spk() { local a; a=$(ark_address "$1"); echo "$a $(sd "$1" address-script "$a" | j 'd["vtxo_script_hex"]')"; }
read GW_ADDR GW_SPK < <(addr_spk gateway); read EMP_ADDR EMP_SPK < <(addr_spk employee); read EVIL_ADDR EVIL_SPK < <(addr_spk evil)

say "1. the apps' private policies; their salted commitments C pinned into the ONE verifier"
$ZKP l1-policy "$RUN_DIR/pol-cashu" cashu_melt 200000 "$GW_SPK" "cashu salt $RUN_DIR" > pol-cashu.out
$ZKP l1-policy "$RUN_DIR/pol-payroll" payroll 50000 "$EMP_SPK" "payroll salt $RUN_DIR" > pol-payroll.out
fact policy_cashu_public "$(cat pol-cashu.out)"; fact policy_payroll_public "$(cat pol-payroll.out)"
d=$(diff "$RUN_DIR/pol-cashu/cashu_melt.simpl" "$RUN_DIR/pol-payroll/payroll.simpl" | grep -c '^<')
[[ "$d" == 1 ]] && step verifiers-differ-only-in-C accept accept "1 line differs" || step verifiers-differ-only-in-C accept refuse "$d lines differ"
prunesrv_up cashu_melt="$RUN_DIR/pol-cashu/cashu_melt.simpl" payroll="$RUN_DIR/pol-payroll/payroll.simpl" || { step prunesrv accept refuse "prunesrv"; finish; exit 1; }

say "2. each app proves its payment (207,879 constraints each)"
if P=$($ZKP l1 "$RUN_DIR/proof-cashu" "$RUN_DIR/pol-cashu" 150000 "$GW_SPK"); then step prove-cashu-melt-150000 accept accept "$P"; else step prove-cashu-melt-150000 accept refuse "$P"; fi
fact proof_cashu "$P"; CASHU_CMR=$(j 'd["cmr"]' <<<"$P"); CASHU_VH=$(j 'd["outputs_hash"]' <<<"$P")
if P=$($ZKP l1 "$RUN_DIR/proof-payroll" "$RUN_DIR/pol-payroll" 40000 "$EMP_SPK"); then step prove-payroll-40000 accept accept "$P"; else step prove-payroll-40000 accept refuse "$P"; fi
fact proof_payroll "$P"; PAY_CMR=$(j 'd["cmr"]' <<<"$P"); PAY_VH=$(j 'd["outputs_hash"]' <<<"$P")
if P=$($ZKP l1 "$RUN_DIR/proof-payover" "$RUN_DIR/pol-payroll" 60000 "$EMP_SPK"); then step over-cap-cannot-be-proven refuse accept "$P"; else step over-cap-cannot-be-proven refuse refuse "$P"; fi
[[ ${#CASHU_CMR} == 64 && ${#PAY_CMR} == 64 ]] || { step proofs-present accept refuse "a proof failed"; finish; exit 1; }
PAYOUT=$(btc_address)
position() { cat > "pos-$1.json" <<JSON
{"cosigner": "$COSIGNER_URL", "engine": "$ENGINE_ZK", "program_hex": "$2", "parameters_hex": "$(printf "simplicityos-zk/frost-l1/$1" | xxd -p | tr -d '\n')",
 "recovery": {"address": "$PAYOUT"}, "mode": "solo", "change_policy": "plain", "evidence": {"file": "$RUN_DIR/ev-$1.hex"}}
JSON
	echo 00 > "ev-$1.hex"; }
fundpos() { rm -f "addr-$1"
	sd "$1" receive "pos-$1.json" "addr-$1" --timeout 120 > "recv-$1.json" &
	local pid=$! i
	for ((i = 0; i < 100; i++)); do [[ -s "addr-$1" ]] && break; sleep 0.2; done
	sd funder send "$(cat "addr-$1")" "$2" >/dev/null || { kill $pid 2>/dev/null; return 1; }
	wait $pid && cat "recv-$1.json"; }
attempt() { # NAME EXPECT WALLET ENVELOPE DEST_ADDR AMOUNT [VH]
	local mk; mk=$(pmark); MARK=$mk; cp "$4" "ev-$3.hex"
	try "$1" "$2" sd "$3" send "$5" "$6"
	PANEL=$(psince "$mk" "${7:-}"); echo "$PANEL" > "panel-$1.json"; fact "panel_$1" "$PANEL"; }

say "3. three coins under the ZK tier, keyed to the panel"
position cashu "$CASHU_CMR"; position payroll "$PAY_CMR"; position payover "$PAY_CMR"
for c in "cashu 150000" "payroll 40000" "payover 60000"; do set -- $c
	if r=$(fundpos $1 $2); then step fund-$1-$2 accept accept "$r"; else step fund-$1-$2 accept refuse "$(cat recv-$1.json)"; fi; done

say "4. cashu_melt: redirect to evil refused by every member asked; melt to the gateway co-signed"
attempt cashu-redirect-to-evil refuse cashu "$RUN_DIR/proof-cashu/envelope.hex" "$EVIL_ADDR" 150000 "$CASHU_VH"
refused_by_each cashu-redirect-refused-by-each-member
replay_unasked cashu-redirect-refused-by-the-unasked-members-too "$MARK" "$RUN_DIR/proof-cashu/envelope.hex" "$CASHU_CMR"
attempt cashu-melt-to-gateway accept cashu "$RUN_DIR/proof-cashu/envelope.hex" "$GW_ADDR" 150000 "$CASHU_VH"
accepted_by_signers cashu-melt-each-signer-verified
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); vs=[v for m in d.values() for v in m["views"]]; sys.exit(0 if vs and all(v["bound"] and v["verdict"]["accept"] for v in vs) else 1)' "$PANEL" \
	&& step cashu-members-judged-the-bound-view accept accept || step cashu-members-judged-the-bound-view accept refuse "$PANEL"
cp panel-cashu-melt-to-gateway.json views-cashu.panel.json
assert_eq "$(spendable gateway)" 150000 gateway-received-150000

say "5. payroll: the cashu proof can't spend a payroll coin; with member 1 down the payroll proof can"
attempt cashu-proof-on-payroll-coin refuse payroll "$RUN_DIR/proof-cashu/envelope.hex" "$EMP_ADDR" 40000
refused_by_each cross-app-refused-by-each-member
member 1 stop
attempt payroll-to-employee-member-1-down accept payroll "$RUN_DIR/proof-payroll/envelope.hex" "$EMP_ADDR" 40000 "$PAY_VH"
accepted_by_signers payroll-each-signer-verified
[[ "$(silent_members "$PANEL")" == 1 ]] && step payroll-signed-without-member-1 accept accept "signers $(panel_signers)" || step payroll-signed-without-member-1 accept refuse "$PANEL"
cp panel-payroll-to-employee-member-1-down.json views-payroll.panel.json
member 1 start
assert_eq "$(spendable employee)" 40000 employee-received-40000

say "6. over cap: 60,000 > 50,000 has no proof; the best evidence (the 40,000 proof) is refused by every member asked"
attempt over-cap-payout refuse payover "$RUN_DIR/proof-payroll/envelope.hex" "$EMP_ADDR" 60000 "$PAY_VH"
refused_by_each over-cap-refused-by-each-member
replay_unasked over-cap-refused-by-the-unasked-members-too "$MARK" "$RUN_DIR/proof-payroll/envelope.hex" "$PAY_CMR"
assert_eq "$(spendable payover)" 60000 payover-coin-unchanged

say "7. blindness: the policy secrets are in nothing any member received (envelope + every member's views)"
for app in cashu payroll; do
	# blindscan wants the views' outputs: read them from every member's own dump (all spends of this coin's CMR)
	python3 - "$ZK_VIEW_DUMP" "$PANEL_N" "$(j 'd["cmr"]' < "$RUN_DIR/proof-$app/meta.json")" > views-$app.json <<'PY'
import json, os, sys
sys.path.insert(0, os.path.join(os.environ['INT'], 'lib'))
from panel import outs_of
d, n, cmr = sys.argv[1], int(sys.argv[2]), sys.argv[3]
out = []
for i in range(1, n + 1):
    p = os.path.join(d, f'member-{i}', 'views.jsonl')
    for l in (open(p).read().splitlines() if os.path.exists(p) else []):
        v = json.loads(l)
        if v['cmr'] == cmr:
            out.append({'member': i, 'outputs': [[a, s.hex()] for a, s in outs_of(bytes.fromhex(v['tx_hex']))]})
print(json.dumps(out))
PY
	s=$(python3 "$FRO/lib/blindscan.py" "$RUN_DIR/pol-$app/policy.json" "$RUN_DIR/proof-$app/envelope.hex" "views-$app.json")
	grep -q '"blind": true' <<<"$s" && step policy-secret-$app accept accept "$s" || step policy-secret-$app accept refuse "$s"
done
finish
