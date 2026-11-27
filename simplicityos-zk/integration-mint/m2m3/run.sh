#!/usr/bin/env bash
# m2m3/run.sh: M2 and M3 of ~/cashu-simplicityos/DEMOS.md through a real CDK mint, in front of the ZK blind
# reserve (M1, integration-mint/blindpay.sh). Single co-signer. Same steps and counting as the plain
# scripts/cashu-mint.sh (25 steps). Needs m2m3/up.sh on a freshly made reserve (the reserve is one coin; its
# window state carries over). Receipt: receipts/zk-mint-<ts>.json. Prints PASS/FAIL.
#
# What differs from the plain run (BLINDPAY.md): the reserve is an on-chain regtest P2TR coin, not an Ark VTXO,
# so "Ark addresses" are bcrt1p addresses: alice pays the mint quote on chain, bob's and evil's balances are
# scantxoutset totals.
set -uo pipefail
M2M3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ZK="$(cd "$M2M3/../.." && pwd)"   # ~/simplicityos-zk on the Mac
[[ -n "${ZK_IN_NIX:-}" ]] || exec nix develop "path:$ZK/integration/nixenv" -c env ZK_IN_NIX=1 bash "$0" "$@"
export BLINDPAY=${BLINDPAY:-$ZK/integration-mint/blindpay.sh}
B=$M2M3/bp.sh   # $BLINDPAY outside our nix shell (blindpay.sh enters its own)
RUN_DIR=$(readlink "$M2M3/run/current" 2>/dev/null) || { echo "FAIL run: m2m3/up.sh first"; exit 1; }
export RUN_DIR
export BLINDPAY_RESERVE=$(cat "$RUN_DIR/reserve.name")
. "$M2M3/lib-mint.sh"
curl -sf "$MINT/v1/info" >/dev/null || { echo "FAIL run: the mint is down (m2m3/up.sh)"; exit 1; }
ts=$(date +%Y%m%d-%H%M%S); RCPT=$M2M3/receipts/zk-mint-$ts.json
STEPS=$RUN_DIR/steps.tsv FACTS=$RUN_DIR/facts.jsonl; : > "$STEPS"; : > "$FACTS"
T0=$(date +%s); RECV_LOG=$ZK/integration-mint/build/cosigner-received.jsonl
RECV_FROM=$( [[ -f $RECV_LOG ]] && wc -l < "$RECV_LOG" | tr -d ' ' || echo 0)
say() { printf '\n\033[1m== %s\033[0m\n' "$*" >&2; }
step() { local g=FAIL; [[ "$2" == "$3" ]] && g=PASS
	printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$g" "$(echo "${4:-}" | tr '\t\n' '  ' | cut -c1-600)" >> "$STEPS"
	echo "STEP $1: expect $2, got $3 -> $g ${4:+($(echo "$4" | cut -c1-160))}" >&2; }
assert_eq() { [[ "$1" == "$2" ]] && step "$3" accept accept "$1 == $2" || step "$3" accept refuse "$1 != $2"; }
fact_get() { python3 -c 'import json,sys
for l in open(sys.argv[1]):
    d = json.loads(l)
    if sys.argv[2] in d: print(d[sys.argv[2]])' "$FACTS" "$1"; }
fact() { python3 -c 'import json,sys
try: v = json.loads(sys.argv[2])
except Exception: v = sys.argv[2]
print(json.dumps({sys.argv[1]: v}))' "$1" "$2" >> "$FACTS"; }
j() { python3 -c "import json,sys; t=sys.stdin.read().strip(); d=json.loads(t.splitlines()[-1]) if t else {}; r=($1); print(json.dumps(r) if isinstance(r,(dict,list)) else r)"; }
# the reserve's balance, from the chain: the value of its current coin (blindpay info's outpoint) as bitcoind sees it unspent
reserve() { python3 "$M2M3/btc.py" outvalue "$("$B" info 2>/dev/null | j 'd.get("outpoint")')" | j 'd["value_sat"]'; }
newaddr() { python3 "$M2M3/btc.py" newaddress | j 'd.get("address")'; }
held() { python3 "$M2M3/btc.py" balance "$1" | j 'd.get("balance_sat")'; }
# a refusal counts only if the reserve's rules made it (the prover could not prove, or the co-signer's OS core or engine
# refused), never an infrastructure failure (unknown reserve, ROS guard, lost session, a down co-signer)
INFRA='unknown reserve|ROS guard|session refused|Connection refused|timed out|error rc='
real_refusal() { grep -qE '(no-proof|os-core|engine)' <<<"$1" && ! grep -qE "$INFRA" <<<"$1"; }
nfail() { grep -c "FAILED: " "$RUN_DIR/processor.log"; }
last_fail() { grep -o "FAILED: .*" "$RUN_DIR/processor.log" | tail -n +"$(( $1 + 1 ))" | tail -1 | cut -c9-300; }   # only failures after count $1
melt_ok() { [[ "$(echo "$1" | j 'd.get("state","")')" == Paid ]]; }

say "0. the reserve, the mint, wallets"
fact reserve_info "$("$B" info 2>/dev/null | tail -1)"
fact mint_methods "$(curl -s "$MINT/v1/info" | j '[m["method"] for m in d["nuts"]["4"]["methods"]]')"
assert_eq "$(curl -s "$MINT/v1/info" | j '"arkoor" in [m["method"] for m in d["nuts"]["4"]["methods"]]')" True mint-up
X=$("$B" info 2>/dev/null | j 'd.get("reserve_key")')
# the reserve address is the co-signer key X (shared with M1's reserves): a stray unspent 400,000 coin there would be
# taken as alice's deposit by `blindpay receive`, so refuse to start on one
STRAY=$(python3 "$M2M3/btc.py" stray "$("$B" address | j 'd["address"]')" 400000)
fact reserve_address_stray_before "$STRAY"
[[ "$(echo "$STRAY" | j 'len(d["stray"])')" == 0 ]] || { echo "FAIL run: a stray 400,000 sat coin already sits at the reserve address"; exit 1; }
BOB=$(newaddr); EVIL=$(newaddr)
fact bob_address "$BOB"; fact evil_address "$EVIL"
printf '#!/bin/sh\nexec "%s" fund "$1" "$2" >/dev/null\n' "$B" > "$RUN_DIR/pay.sh"; chmod +x "$RUN_DIR/pay.sh"

say "M2.1 alice mints 400,000 sat of ecash by paying the reserve"
OUT=$(cashu mint 400000 --pay "$RUN_DIR/pay.sh"); fact m2_mint "$OUT"
[[ "$(echo "$OUT" | j 'd.get("minted_sat")')" == 400000 ]] && step m2-mint-400k accept accept "$OUT" || step m2-mint-400k accept refuse "$OUT"
assert_eq "$(echo "$OUT" | j 'd.get("minted_sat")')" 400000 m2-minted-400k
assert_eq "$(reserve)" 400000 m2-reserve-holds-400k
REC=$("$B" presign-recovery 2>/dev/null | tail -1); fact m2_recovery "$REC"
[[ "$(echo "$REC" | j 'd.get("status")')" == presigned ]] && step m2-reserve-recoverable accept accept "$REC" || step m2-reserve-recoverable accept refuse "$REC"

say "M2.2 alice melts 100,000 sat to bob"
OUT=$(cashu melt "$BOB" 100000); fact m2_melt_100k "$OUT"
melt_ok "$OUT" && step m2-melt-100k-to-bob accept accept "$OUT" || step m2-melt-100k-to-bob accept refuse "$OUT"
assert_eq "$(echo "$OUT" | j 'd.get("state")')" Paid m2-melt-paid
assert_eq "$(held "$BOB")" 100000 m2-bob-received-100k
assert_eq "$(cashu balance | j 'd["balance_sat"]')" 300000 m2-alice-ecash-300k
assert_eq "$(reserve)" 300000 m2-reserve-300k

say "M2.3 someone with the reserve wallet pays themselves (no quote key): refused"
OUT=$("$B" attack-drain --amount 50000 --dest "$EVIL" 2>&1); rc=$?; fact m2_drain "$OUT"
if [[ $rc == 0 ]]; then step m2-drain-refused refuse accept "$OUT"
elif [[ $rc == 3 ]] && real_refusal "$OUT"; then step m2-drain-refused refuse refuse "$(echo "$OUT" | j 'd.get("stage","")+": "+d.get("reason","")')"
else step m2-drain-refused refuse error "$(tail -c 300 <<<"$OUT")"; fi
assert_eq "$(held "$EVIL")" 0 m2-evil-got-nothing
assert_eq "$(reserve)" 300000 m2-reserve-unchanged

say "M3.1 a 250,000 sat melt is above the 200,000 cap: it fails, the ecash stays"
NF=$(nfail); OUT=$(cashu melt "$BOB" 250000); fact m3_melt_250k "$OUT"
sleep 2; WHY=$(last_fail "$NF"); fact m3_melt_250k_reason "$WHY"
if melt_ok "$OUT"; then step m3-melt-over-cap refuse accept "$OUT"; elif real_refusal "$WHY"; then step m3-melt-over-cap refuse refuse "$WHY"; else step m3-melt-over-cap refuse error "$WHY"; fi
real_refusal "$WHY" && step m3-refused-by-program accept accept "$WHY" || step m3-refused-by-program accept refuse "not a reserve-rule refusal: $WHY"
assert_eq "$(cashu balance | j 'd["balance_sat"]')" 300000 m3-alice-ecash-kept
assert_eq "$(reserve)" 300000 m3-reserve-unchanged

say "M3.2 velocity: 150,000 more fits the 300,000-per-hour window; another 100,000 does not"
OUT=$(cashu melt "$BOB" 150000); fact m3_melt_150k "$OUT"
melt_ok "$OUT" && step m3-melt-150k-in-window accept accept "$OUT" || step m3-melt-150k-in-window accept refuse "$OUT"
assert_eq "$(held "$BOB")" 250000 m3-bob-received-250k
NF=$(nfail); OUT=$(cashu melt "$BOB" 100000); fact m3_melt_100k "$OUT"
sleep 2; WHY=$(last_fail "$NF"); fact m3_melt_100k_reason "$WHY"
if melt_ok "$OUT"; then step m3-melt-over-velocity refuse accept "$OUT"; elif real_refusal "$WHY"; then step m3-melt-over-velocity refuse refuse "$WHY"; else step m3-melt-over-velocity refuse error "$WHY"; fi
assert_eq "$(reserve)" 150000 m3-reserve-150k
assert_eq "$(cashu balance | j 'd["balance_sat"]')" 150000 m3-alice-ecash-150k

say "M3.3 the operator sweeps 40,000 to the cold vault: refused, the reserve would fall below the mint's liabilities"
DB=$(ls "$RUN_DIR"/mint/*.sqlite 2>/dev/null | head -1)
LIAB=$(mint_liab 2>/dev/null || echo "")
fact mint_liabilities_sat "${LIAB:-unknown}"
assert_eq "${LIAB:-x}" 150000 m3-liabilities-from-mint-db
OUT=$("$B" pay --path sweep --amount 40000 --dest vault --quote "sweep-$ts" --liab-db "$DB" 2>&1); rc=$?; fact m3_sweep "$OUT"
if [[ $rc == 0 ]]; then step m3-sweep-below-liabilities refuse accept "$OUT"
elif [[ $rc == 3 ]] && real_refusal "$OUT"; then step m3-sweep-below-liabilities refuse refuse "$(echo "$OUT" | j 'd.get("stage","")+": "+d.get("reason","")')"
else step m3-sweep-below-liabilities refuse error "$(tail -c 300 <<<"$OUT")"; fi
assert_eq "$(reserve)" 150000 m3-reserve-still-covers-liabilities

say "summary"
fact final "$(printf '{"alice_ecash": %s, "bob": %s, "evil": %s, "reserve": %s}' "$(cashu balance | j 'd["balance_sat"]')" "$(held "$BOB")" "$(held "$EVIL")" "$(reserve)")"
fact processor_journal "$(python3 -c 'import json,sys; print(json.dumps([json.loads(l) for l in open(sys.argv[1])]))' "$RUN_DIR/state/processor-journal.jsonl" 2>/dev/null || echo '[]')"
# blindness: everything the co-signer process received during this run
if [[ -f $RECV_LOG ]]; then tail -n +"$((RECV_FROM + 1))" "$RECV_LOG" > "$RUN_DIR/cosigner-received.jsonl"
	python3 "$M2M3/blindscan_m2m3.py" "$RUN_DIR" > "$RUN_DIR/blindscan.json"; fact blindness_scan "$(cat "$RUN_DIR/blindscan.json")"
else fact blindness_scan '{"error": "no co-signer receive log"}'; fi
python3 - "$STEPS" "$FACTS" "$RCPT" "$T0" <<'PY'
import json, sys, time
steps = [dict(zip(["step", "expect", "got", "grade", "detail"], l.rstrip("\n").split("\t"))) for l in open(sys.argv[1]) if l.strip()]
facts = {}
for l in open(sys.argv[2]):
    if l.strip(): facts.update(json.loads(l))
ok = sum(s["grade"] == "PASS" for s in steps)
res = "PASS" if steps and ok == len(steps) else "FAIL"
json.dump({"format": "simplicityos-zk/m2m3-receipt/v1", "level": "regtest", "result": res, "cell": "zk-blind-reserve (single co-signer)",
           "bar": "~/cashu-simplicityos DEMOS.md M2+M3, plain single co-signer 25/25", "steps": steps, "facts": facts,
           "passed": ok, "total": len(steps), "seconds": int(time.time()) - int(sys.argv[4]),
           "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, open(sys.argv[3], "w"), indent=1)
print(f"{res} m2m3: {ok}/{len(steps)} steps ({sys.argv[3]})")
sys.exit(0 if res == "PASS" else 1)
PY
