#!/usr/bin/env bash
# integration/run-l2-blind.sh: Level 2 BLIND co-signing, end to end, on the regtest Ark (stock captaind).
#   A joint program coin C = KeyAgg(U, S) under the zk-blind tier (policy: pay only employee's key, <= cap) is
#   funded by an arkoor payment, then pays its full value to employee by arkoor. Both signatures the package
#   needs (the VTXO -> checkpoint tx, and the checkpoint -> arkoor tx) go through the blind route: the wallet
#   blinds, proves (circuit l2/circuit/ark_policy.circom, Groth16, the co-signer's root key and captaind's key
#   pinned), sends c + the proof; the co-signer builds the blind view itself, its engine checks the proof, it
#   returns the blinded partial; the wallet unblinds; captaind (unmodified) aggregates as usual.
#   Every byte the co-signer process received during the payment is logged (ZK_RECV_LOG) and scanned for the
#   transactions, sighashes, outputs and amount.
#   Also: a tampered proof is refused; a redirected payment cannot be proven; two nonce-rule tests (a second
#   open nonce for the same key and stage is refused; after a co-signer restart an open session is refused,
#   and a used session replayed is refused).
# Prints PASS/FAIL lines; receipt in integration/receipts/l2blind-<ts>.json.
set -uo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/run-l2-blind.sh" "$@"; }
. "$INT/env.sh" || exit 1
. "$INT/lib/runlock.sh"
. "$INT/lib/prunesrv.sh"
L2=$INT/l2
export SDEMO=$INT/build/target/demos/debug/sdemo                   # the driver with the blind custody overlay
export ZK_BLIND_ENGINE=$("$COSIGNER_EXEC" engines --engines simplicityos-zk | python3 -c 'import json,sys; print([e.split()[1] for e in json.load(sys.stdin) if e.startswith("simplicity-btc-zk-blind")][0])')
export ZK_BLIND_WALLET=$L2/blindwallet.py
. "$INT/lib/common.sh" l2blind
export ZK_BLIND_POLICY_DIR=$RUN_DIR/policy ZK_BLIND_STATE_DIR=$RUN_DIR/blind-state
mkdir -p "$ZK_BLIND_POLICY_DIR" "$ZK_BLIND_STATE_DIR"
fact engine_zk_blind "$ZK_BLIND_ENGINE"
AMOUNT=${L2_AMOUNT:-50000}; CAP=60000
[[ -f "$L2/build/ap.zkey" && -f "$L2/build/ap_vk.json" ]] || { step circuit-ready accept refuse "run l2/setup.sh"; finish; exit 1; }

say "0. wallets: funder, employee, evil (plain); blind (a joint program wallet)"
for w in funder employee evil blind; do wallet $w >/dev/null; done
fund funder 600000
b=$(board funder 400000) && fact funder_board "$b"
EMP_ADDR=$(ark_address employee); EMP_SPK=$(sd employee address-script "$EMP_ADDR" | j 'd["vtxo_script_hex"]')
EVIL_ADDR=$(ark_address evil)
PAYOUT=$(btc_address); PAYOUT_SPK=$(hbtc getaddressinfo "$PAYOUT" | j 'd["scriptPubKey"]')
SERVER=$(sd funder info | j 'd["server_pubkey"]')
fact server_pubkey "$SERVER"

say "1. the app's private policy (pay only employee's key, <= $CAP sat) and its pinned verifier"
python3 - "$ZK_BLIND_POLICY_DIR/policy.json" "$EMP_SPK" "$CAP" <<'PY'
import json, os, sys, hashlib
sys.path.insert(0, os.environ['INT'] + '/l2')
from blindlib import policy_commitment, R_FIELD
out, spk, cap = sys.argv[1], bytes.fromhex(sys.argv[2]), int(sys.argv[3])
allow = spk[2:]
salt = int.from_bytes(os.urandom(32), 'big') % R_FIELD
C = policy_commitment(cap, allow, salt)
json.dump({'cap': cap, 'allow_key': allow.hex(), 'salt': salt, 'C': '%064x' % C}, open(out, 'w'), indent=1)
print('%064x' % C)
PY
C=$(j 'd["C"]' < "$ZK_BLIND_POLICY_DIR/policy.json")
# the ONE verifier text for this circuit (generated once, cached), with this app's C pinned
if [[ ! -f "$L2/build/blind_base.simpl" ]]; then
	(cd "$L2/build" && GROTH_BINDING_JET=outputs_hash GROTH_PIN_SIBLINGS=$(printf '%064x' 1) python3 "$SG/tools/groth16_snarkjs.py" program ap_vk.json --values 1 --out blind_base >/dev/null)
fi
python3 - "$L2/build/blind_base.simpl" "$RUN_DIR/blind.simpl" "$C" <<'PY'
import sys
s = open(sys.argv[1]).read(); old = '(const 0x%064x)' % 1
assert s.count(old) == 1, s.count(old)
open(sys.argv[2], 'w').write(s.replace(old, '(const 0x%s)' % sys.argv[3]))
PY
# the ownership-attestation verifier: one per co-signer (its root key is pinned), not per policy
if [[ ! -f "$L2/build/own.simpl" ]]; then
	(cd "$L2/build" && GROTH_BINDING_JET=outputs_hash GROTH_PIN_SIBLINGS=$(printf '%064x' 0) python3 "$SG/tools/groth16_snarkjs.py" program op_vk.json --values 1 --out own >/dev/null)
fi
prunesrv_up blind="$RUN_DIR/blind.simpl" own="$L2/build/own.simpl" || { step prunesrv accept refuse "prunesrv"; finish; exit 1; }
OWN_CMR=$(python3 -c 'import socket,json,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(b"cmr own\n"); print(json.loads(s.recv(4096))["cmr"])' "$PRUNESRV_PORT")
echo "$OWN_CMR" > "$L2/build/own.cmr"; export ZK_BLIND_OWN_CMR=$OWN_CMR
fact ownership_verifier_cmr "$OWN_CMR"
# (re)start the co-signer so it runs with this configuration and an empty in-memory nonce table
"$HARNESS/cell.sh" "$CELL" down >/dev/null 2>&1; "$HARNESS/cell.sh" "$CELL" up >/dev/null 2>&1
CMR=$(python3 -c 'import socket,json,sys; s=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); s.sendall(b"cmr blind\n"); print(json.loads(s.recv(4096))["cmr"])' "$PRUNESRV_PORT")
fact verifier_cmr "$CMR"; fact policy_commitment_C "$C"
cat > prog.json <<JSON
{"cosigner": "$COSIGNER_URL", "engine": "$ZK_BLIND_ENGINE", "program_hex": "$CMR", "parameters_hex": "$PAYOUT_SPK",
 "recovery": {"address": "$PAYOUT"}, "claim_witness_hex": "00", "evidence": {"hex": "00"}}
JSON
PID_HEX=$(python3 -c 'import hashlib,sys; e,p,q=sys.argv[1:4]; t=hashlib.sha256(b"Sapio/Emulation/Program/v1").digest(); P=bytes.fromhex(p); Q=bytes.fromhex(q); print(hashlib.sha256(t+t+bytes.fromhex(e)+len(P).to_bytes(4,"little")+P+len(Q).to_bytes(4,"little")+Q).hexdigest())' "$ZK_BLIND_ENGINE" "$CMR" "$PAYOUT_SPK")
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["prunesrv_name"]="blind"; json.dump(d, open(sys.argv[2],"w"))' "$ZK_BLIND_POLICY_DIR/policy.json" "$ZK_BLIND_POLICY_DIR/$PID_HEX.json"
fact program_id "$PID_HEX"

say "2. fund the blind coin by an arkoor payment of $AMOUNT sat (the co-signer pre-signs its recovery claim)"
fundblind() { rm -f addr-blind; sd blind receive prog.json addr-blind --timeout 120 > recv-blind.json &
	local pid=$! i; for ((i = 0; i < 100; i++)); do [[ -s addr-blind ]] && break; sleep 0.2; done
	sd funder send "$(cat addr-blind)" $AMOUNT >/dev/null || { kill $pid 2>/dev/null; return 1; }
	wait $pid && cat recv-blind.json; }
if r=$(fundblind); then step fund-blind-coin accept accept "$r"; else step fund-blind-coin accept refuse "$(cat recv-blind.json)"; fi
assert_eq "$(spendable blind)" $AMOUNT blind-coin-$AMOUNT

say "3. a tampered proof (one flipped bit): the co-signer refuses, the coin stays"
ZK_BLIND_ATTACK=tamper try tampered-proof refuse sd blind send "$EMP_ADDR" $AMOUNT
fact cosigner_said_tampered "$(grep '"op":"blind/sign"' "$ZK_BLIND_LOG" | tail -1)"
assert_eq "$(spendable blind)" $AMOUNT coin-unchanged-after-tamper

say "4. a redirected payment (to evil) cannot be proven: no signature is ever asked for"
try redirect-to-evil refuse sd blind send "$EVIL_ADDR" $AMOUNT
grep -q "no proof" "$RUN_DIR/sdemo.stderr" && step redirect-has-no-proof accept accept "witness generation failed" || step redirect-has-no-proof accept refuse "$(tail -3 "$RUN_DIR/sdemo.stderr")"
assert_eq "$(spendable blind)" $AMOUNT coin-unchanged-after-redirect
assert_eq "$(spendable evil)" 0 evil-got-nothing

say "5. the payment: $AMOUNT sat to employee, both package signatures blind"
SINCE=$(python3 -c 'import time; print(time.time())')
rm -rf "$ZK_BLIND_STATE_DIR"/*/
try blind-payment-to-employee accept sd blind send "$EMP_ADDR" $AMOUNT
assert_eq "$(spendable employee)" $AMOUNT employee-received-$AMOUNT
assert_eq "$(spendable blind)" 0 blind-coin-spent
RESULTS=$(ls "$ZK_BLIND_STATE_DIR"/*/result.json 2>/dev/null | tr '\n' ' ')
fact blind_sessions "$(for f in $RESULTS; do python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d.pop("hidden"); print(json.dumps(d))' "$f"; done | python3 -c 'import json,sys; print(json.dumps([json.loads(l) for l in sys.stdin]))')"
stages=$(for f in $RESULTS; do j 'd["stage"]' < "$f"; done | sort | tr '\n' ' ')
[[ "$stages" == "checkpoint ownership vtxo " ]] && step every-cosigner-signature-blind accept accept "blind sessions: $stages(the ownership attestation and both package signatures)" \
	|| step every-cosigner-signature-blind accept refuse "blind sessions: $stages"
nonblind=$(python3 -c 'import json,sys; t=float(sys.argv[2]); print(sum(1 for r in map(json.loads, open(sys.argv[1])) if r["at"] >= t and r["path"] in ("/v1/prepare", "/v1/finish", "/v1/sign", "/ark/prepare", "/ark/finish")))' "$ZK_RECV_LOG" "$SINCE")
assert_eq "$nonblind" 0 no-non-blind-cosigner-requests-during-payment
s=$(python3 "$L2/recvscan.py" "$ZK_RECV_LOG" "$SINCE" $RESULTS dest_spk="$EMP_SPK")
fact received_scan "$s"
grep -q '"blind": true' <<<"$s" && step cosigner-never-received-tx-outputs-amounts accept accept "$s" || step cosigner-never-received-tx-outputs-amounts accept refuse "$s"
fact cosigner_requests_during_payment "$(python3 -c 'import json,sys; t=float(sys.argv[2]); print(json.dumps([{"path": r["path"], "bytes": len(r["body_hex"])//2, "body": bytes.fromhex(r["body_hex"]).decode("utf-8","replace")[:1500]} for r in map(json.loads, open(sys.argv[1])) if r["at"] >= t]))' "$ZK_RECV_LOG" "$SINCE")"

say "6. nonce rules: one open nonce per key and stage; nothing survives a restart; no replay"
KEYJ=$ZK_BLIND_STATE_DIR/programkey.json
EXP=$(sd employee balance | python3 -c 'import json,sys; v=json.load(sys.stdin)["vtxos"]; print(v[0]["expiry_height"] if v else 500)')
first=$(python3 "$L2/rawblind.py" commit "$COSIGNER_URL" "$KEYJ" "$SERVER" 12 "$EXP" vtxo)
second=$(python3 "$L2/rawblind.py" commit "$COSIGNER_URL" "$KEYJ" "$SERVER" 12 "$EXP" vtxo)
grep -q '"session"' <<<"$first" && grep -q 'ROS guard' <<<"$second" && step concurrent-nonce-refused accept accept "first: $first | second: $second" \
	|| step concurrent-nonce-refused accept refuse "first: $first | second: $second"
OPEN_SID=$(j 'd.get("session","")' <<<"$first")
"$HARNESS/cell.sh" "$CELL" down >/dev/null 2>&1; "$HARNESS/cell.sh" "$CELL" up >/dev/null 2>&1
after=$(python3 "$L2/rawblind.py" sign "$COSIGNER_URL" "$OPEN_SID")
grep -q 'never restored' <<<"$after" && step restart-open-session-refused accept accept "$after" || step restart-open-session-refused accept refuse "$after"
USED_SID=$(for f in $RESULTS; do j 'd["session"]' < "$f"; done | head -1)
replay=$(python3 "$L2/rawblind.py" sign "$COSIGNER_URL" "$USED_SID")
grep -q 'refused' <<<"$replay" && step used-session-replay-refused accept accept "$replay" || step used-session-replay-refused accept refuse "$replay"
fact nonce_store "$(ls "$ZK_BLIND_STORE" | wc -l | tr -d ' ') session records in $ZK_BLIND_STORE"
finish
