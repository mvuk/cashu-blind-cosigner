#!/usr/bin/env bash
# route/run-ark-melt.sh: ONE reserve melt with change on Ark, end to end, on the route stack (ports 19900-19939):
# real VTXOs, STOCK captaind, this route's co-signer (blind route, reserve stages), BLINDPAY_BACKEND=ark.
#   setup (verifiers in prunesrv, register) -> deposit 300,000 sat by arkoor -> pre-sign recovery ->
#   melt 100,000 to employee (liab 150,000): 4 blind sessions (own-reserve, vtxo-reserve, cp-reserve 0 and 1) ->
#   employee holds 100,000, the reserve 200,000 under the SAME joint key; the co-signer log never holds x, dest or the txs.
# Needs integration-mint/ark/build/{own_policy2,vtxo_reserve,cp_reserve}.zkey. Stops nothing (route/down.sh after).
set -uo pipefail
ROUTE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$ROUTE"; exec nix develop "path:$ROUTE/../../../integration/nixenv" -c env ZK_IN_NIX=1 bash "$ROUTE/run-ark-melt.sh" "$@"; }
. "$ROUTE/env.sh" || exit 1
. "$IINT/lib/common.sh" arkmelt
. "$ROUTE/lib/prunesrv.sh"
export BLINDPAY_BACKEND=ark
BP() { python3 "$ROUTE/blindpay.py" "$@"; }
DEP=${DEP:-300000}; X=${X:-100000}; LIAB=${LIAB:-150000}

# a new reserve for this run (old state kept aside: a wallet's key assignments persist)
[[ -d "$ROUTE/build/ark-reserve" ]] && mv "$ROUTE/build/ark-reserve" "$ROUTE/build/ark-reserve.$(date +%s)"
mkdir -p "$ROUTE/build/ark-reserve"
say "0. reserve setup: policy, the three verifiers (prunesrv), registration with the co-signer"
r=$(BP setup 2>>setup.stderr | tail -1)
if echo "$r" | grep -q prunesrv; then
	args=$(python3 -c 'import json,sys; print(" ".join(f"{k}={v}" for k, v in json.load(open(sys.argv[1])).items()))' "$ROUTE/build/ark-reserve/prunesrv.json")
	prunesrv_up $args || { step prunesrv accept refuse "prunesrv"; finish; exit 1; }
	r=$(BP setup 2>>setup.stderr | tail -1)
fi
echo "$r" | grep -q '"ready"' && step reserve-setup accept accept "$r" || { step reserve-setup accept refuse "$r"; finish; exit 1; }

say "1. wallets: funder, employee; fund and board the funder"
for w in funder employee; do wallet $w >/dev/null; done
fund funder 900000
b=$(board funder 600000) && fact funder_board "$b"
EMP_ADDR=$(ark_address employee)

say "2. deposit $DEP sat to the reserve (an arkoor payment to the reserve's program address)"
rm -f recv.err; BP receive --amount $DEP --quote dep1 --timeout 300 > recv.json 2> recv.err &
rp=$!
for ((i = 0; i < 300; i++)); do grep -q '^address ' recv.err 2>/dev/null && break; sleep 0.2; done
RADDR=$(grep '^address ' recv.err | head -1 | cut -d' ' -f2); fact reserve_address "$RADDR"
sd funder send "$RADDR" $DEP >/dev/null || step deposit-send accept refuse "$(tail -3 "$RUN_DIR/sdemo.stderr" 2>/dev/null)"
wait $rp; grep -q '"received"' recv.json && step deposit accept accept "$(cat recv.json)" || { step deposit accept refuse "$(cat recv.json; tail -5 recv.err)"; finish; exit 1; }

say "3. shepherd's pre-signed recovery claim for the reserve VTXO"
r=$(BP presign-recovery 2>>pay.stderr | tail -1); step presign-recovery accept "$(echo "$r" | grep -q '"presigned"' && echo accept || echo refuse)" "$r"

say "4. the melt: $X sat to employee, change back to the reserve (liabilities $LIAB)"
mark=$(wc -l < "$ZK_RECV_LOG" 2>/dev/null || echo 0)
r=$(BP pay --path melt --amount $X --dest "$EMP_ADDR" --quote melt1 --liab $LIAB 2>>pay.stderr | tail -1)
echo "$r" | grep -q '"paid"' && step melt-with-change accept accept "$r" || step melt-with-change accept refuse "$r $(tail -5 pay.stderr)"
assert_eq "$(spendable employee)" $X employee-received-$X
r=$(BP info 2>/dev/null | tail -1); fact reserve_info "$r"
assert_eq "$(echo "$r" | python3 -c 'import json,sys; print(json.load(sys.stdin)["wallet_spendable_sat"])')" $((DEP - X)) reserve-change-$((DEP - X))

say "5. blindness: what the co-signer received since the melt holds none of x, dest, the txs"
python3 - "$ZK_RECV_LOG" "$mark" "$ROUTE/build/ark-reserve/blind-state" <<'PY' && step cosigner-blind accept accept "no hidden value in the request log" || step cosigner-blind accept refuse "leak"
import json, os, sys, glob
log, mark, d = sys.argv[1], int(sys.argv[2]), sys.argv[3]
body = ''.join(json.loads(l)['body_hex'] for l in open(log).read().splitlines()[mark:])
secrets = set()
for f in glob.glob(f'{d}/*/result.json'):
    r = json.load(open(f))['hidden']
    secrets |= {r.get('m'), r.get('tx_hex'), r.get('preimage')} - {None}
    for v, s in r.get('outs', []):
        secrets.add(s[4:]); secrets.add(int(v).to_bytes(8, 'little').hex())
leaks = [s for s in secrets if s and len(s) >= 16 and s in body]
print('scanned', len(secrets), 'hidden values; leaks', leaks)
sys.exit(1 if leaks else 0)
PY
finish
