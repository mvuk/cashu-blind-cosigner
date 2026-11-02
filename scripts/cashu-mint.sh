#!/usr/bin/env bash
# scripts/cashu-mint.sh: a Cashu mint (cdk-mintd) whose reserve is a
# SimplicityOS 🌸 program coin on Ark, end to end on regtest. Run inside
# `nix develop`, after scripts/up.sh. QS_CELL=simplicity-on for a 2-of-3 FROST panel.
#
#  M2  alice mints 400k ecash by paying the mint's Ark address (the reserve);
#      she melts 100k to bob's Ark address: the processor gets the mint's
#      quote signature over that exact payment, the co-signer runs the
#      program and signs; anyone holding the reserve wallet who tries to pay
#      themselves is refused.
#  M3  a melt above the per-melt cap fails (her ecash is kept); a second melt
#      fits the velocity window, a third doesn't; an operator sweep to the
#      cold vault is refused while it would leave the reserve below the
#      mint's own liabilities (issued minus redeemed, read from its database).
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/env.sh" || exit 2
ts=$(date +%Y%m%d-%H%M%S)
export DEMO_ID=cashu-mint DEMO_DIR=$CS_ROOT/scripts
export RUN_DIR=$CS_RUN/cashu-mint/$CELL-$ts RECEIPT_DIR=$CS_ROOT/receipts/cashu-mint
export RECEIPT_JSON=$RECEIPT_DIR/$CELL-$ts.json
mkdir -p "$RUN_DIR/wallets" "$RECEIPT_DIR"
. "$HARNESS/lib.sh"; . "$DEMOS/simplicity-runner/e2e/lib.sh"
for x in "$SRUN" "$CDK_MINTD" "$ARK_CASHU"; do [[ -x "$x" ]] || skip "missing $x (scripts/build.sh)"; done
say() { printf '\n\033[1m== %s\033[0m\n' "$*" >&2; }
PPORT=$((19480 + (${#CELL} % 5))); MPORT=$((PPORT + 10)); MINT=http://127.0.0.1:$MPORT
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

say "0. wallets, the reserve program, the processor and the mint"
wallet alice >/dev/null; wallet bob >/dev/null; wallet evil >/dev/null
fund alice 700000
board alice 500000 >/dev/null || { step setup accept refuse "alice board failed"; finish; exit 1; }
setup=$("$CS_ROOT/scripts/reserve-setup.sh" "$RUN_DIR") || { step setup accept refuse "reserve setup failed"; finish; exit 1; }
fact reserve_program "$setup"
RESERVE_DIR=$RUN_DIR/wallets/reserve STATE_DIR=$RUN_DIR/state PROCESSOR_ADDR=127.0.0.1:$PPORT \
	python3 "$CS_ROOT/processor/arkoor_processor.py" 2> "$RUN_DIR/processor.log" & pids+=($!)
mkdir -p "$RUN_DIR/mint"
cat > "$RUN_DIR/mint/config.toml" <<TOML
[info]
url = "$MINT/"
listen_host = "127.0.0.1"
listen_port = $MPORT
mnemonic = "env:CDK_MINTD_MNEMONIC"

[mint_info]
name = "cashu-simplicityos demo mint"
description = "reserve under a SimplicityOS program (regtest)"

[database]
engine = "sqlite"

[payment_backend]
backend = "grpcprocessor"
unit = "sat"

[grpc_processor]
supported_units = ["sat"]
address = "127.0.0.1"
port = $PPORT
allow_insecure = true
TOML
sleep 2
# a fixed test mnemonic (regtest demo only)
export CDK_MINTD_MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
"$CDK_MINTD" --work-dir "$RUN_DIR/mint" config init --new-mint --file "$RUN_DIR/mint/config.toml" > "$RUN_DIR/mint.log" 2>&1 \
	|| { step mint-config accept refuse "$(tail -3 "$RUN_DIR/mint.log")"; finish; exit 1; }
"$CDK_MINTD" --work-dir "$RUN_DIR/mint" --enable-logging >> "$RUN_DIR/mint.log" 2>&1 & pids+=($!)
for i in $(seq 60); do curl -sf "$MINT/v1/info" >/dev/null && break; sleep 1; done
check mint-up curl -sf "$MINT/v1/info"
curl -sf "$MINT/v1/info" >/dev/null || { log "mint did not start: $(tail -5 "$RUN_DIR/mint.log")"; finish; exit 1; }
fact mint_methods "$(curl -s "$MINT/v1/info" | j '[m["method"] for m in d["nuts"]["4"]["methods"]]')"
cashu() { "$ARK_CASHU" "$RUN_DIR/wallets/alice-ecash" "$MINT" "$@" 2>>"$RUN_DIR/ark-cashu.stderr"; }
printf '#!/bin/sh\nexec "%s" "%s" send "$1" "$2" >/dev/null\n' "$SDEMO" "$RUN_DIR/wallets/alice" > "$RUN_DIR/pay.sh"; chmod +x "$RUN_DIR/pay.sh"

say "M2.1 alice mints 400,000 sat of ecash by paying the reserve over Ark"
try m2-mint-400k accept cashu mint 400000 --pay "$RUN_DIR/pay.sh"
assert_eq "$(echo "$OUT" | j 'd.get("minted_sat")')" 400000 m2-minted-400k
assert_eq "$(spendable reserve)" 400000 m2-reserve-holds-400k
check m2-reserve-recoverable sd reserve recoverable

say "M2.2 alice melts 100,000 sat to bob's Ark address"
try m2-melt-100k-to-bob accept cashu melt "$(ark_address bob)" 100000
assert_eq "$(echo "$OUT" | j 'd.get("state")')" Paid m2-melt-paid
assert_eq "$(spendable bob)" 100000 m2-bob-received-100k
assert_eq "$(cashu balance | j 'd["balance_sat"]')" 300000 m2-alice-ecash-300k
assert_eq "$(spendable reserve)" 300000 m2-reserve-300k

say "M2.3 someone with the reserve wallet pays themselves: the co-signer refuses"
prefuse m2-drain-refused sd reserve send "$(ark_address evil)" 50000
assert_eq "$(spendable evil)" 0 m2-evil-got-nothing
assert_eq "$(spendable reserve)" 300000 m2-reserve-unchanged

say "M3.1 a 250,000 sat melt is above the 200,000 per-melt cap: it fails, the ecash stays"
OUT=$(cashu melt "$(ark_address bob)" 250000)
if [[ "$(echo "$OUT" | j 'd.get("state","")')" == Paid ]]; then step m3-melt-over-cap refuse accept "$OUT"; else step m3-melt-over-cap refuse refuse "$(echo "$OUT" | cut -c1-200)"; fi
grep -q "program refused" "$RUN_DIR/state/sdemo.stderr" "$RUN_DIR/processor.log" 2>/dev/null && step m3-refused-by-program accept accept "co-signer: program refused" || step m3-refused-by-program accept refuse "no program refusal logged"
assert_eq "$(cashu balance | j 'd["balance_sat"]')" 300000 m3-alice-ecash-kept
assert_eq "$(spendable reserve)" 300000 m3-reserve-unchanged

say "M3.2 velocity: 150,000 more fits the 300,000-per-hour window; another 100,000 does not"
try m3-melt-150k-in-window accept cashu melt "$(ark_address bob)" 150000
assert_eq "$(spendable bob)" 250000 m3-bob-received-250k
OUT=$(cashu melt "$(ark_address bob)" 100000)
if [[ "$(echo "$OUT" | j 'd.get("state","")')" == Paid ]]; then step m3-melt-over-velocity refuse accept "$OUT"; else step m3-melt-over-velocity refuse refuse "$(echo "$OUT" | cut -c1-200)"; fi
assert_eq "$(spendable reserve)" 150000 m3-reserve-150k
assert_eq "$(cashu balance | j 'd["balance_sat"]')" 150000 m3-alice-ecash-150k

say "M3.3 the operator sweeps 40,000 to the cold vault: refused, the reserve would fall below the mint's liabilities"
DB=$(ls "$RUN_DIR"/mint/*.sqlite 2>/dev/null | head -1)
LIAB=$(sqlite3 "$DB" "select coalesce(sum(total_issued) - sum(total_redeemed), 0) from keyset_amounts;" 2>/dev/null || echo "")
fact mint_liabilities_sat "${LIAB:-unknown}"
assert_eq "${LIAB:-x}" 150000 m3-liabilities-from-mint-db
python3 - "$RUN_DIR/state" "${LIAB:-0}" <<'PY'
import json, sys, time
st, liab = sys.argv[1], int(sys.argv[2])
setup = json.load(open(f"{st}/setup.json")); cur = json.load(open(f"{st}/reserve-state.json"))["state"]
x, t = 40000, int(time.time())
nxt = [x, t] if t >= cur[1] + 3600 else [cur[0] + x, cur[1]]
v = {"path": "sweep", "funding": {"value": cur[2], "params": {"spent_in_window": cur[0], "window_start": cur[1]}},
     "tx": {"logical_outputs": [{"value": x, "to": "ark:ColdVault"}, {"value": cur[2] - x, "to": f"self(s={nxt[0]},w={nxt[1]})"}]},
     "evidence": [{"kind": "party_sig", "signer": "Op", "message": "sweep"},
                  {"kind": "liabilities", "signer": "L", "message": "liabilities", "fields": {"liab": liab, "t": t - 5}},
                  {"kind": "clock_attestation", "signer": "K", "message": "clock", "fields": {"t": t}}],
     "context": {"clock": {"now": t, "source": "attestor:K"}}}
json.dump(dict(setup["base"], state=cur, vector=v), open(setup["spend_file"], "w"))
json.dump(nxt + [cur[2] - x], open(f"{st}/sweep-next.json", "w"))
PY
NEXT_T=$("$SRUN" emit - <<< "$(python3 -c "import json; s=json.load(open('$RUN_DIR/state/setup.json')); print(json.dumps(dict(s['base'], recur='setup', states=[json.load(open('$RUN_DIR/state/sweep-next.json'))])))")" | j 'd["states"][0]["t"]')
sd reserve assign-next "$RUN_DIR/state/rprog.json" --state-secret "$NEXT_T" >/dev/null
prefuse m3-sweep-below-liabilities sd reserve send "$(sd cold ark-address | j 'd["address"]')" 40000
assert_eq "$(spendable reserve)" 150000 m3-reserve-still-covers-liabilities

say "summary"
log "alice ecash $(cashu balance | j 'd["balance_sat"]') · bob $(spendable bob) · evil $(spendable evil) · reserve $(spendable reserve) sat"
fact processor_log "$(tail -n 30 "$RUN_DIR/processor.log" | python3 -c 'import sys,json; print(json.dumps([l.rstrip() for l in sys.stdin]))')"
members_refused 2>/dev/null || true
finish
