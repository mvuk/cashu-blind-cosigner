#!/usr/bin/env bash
# cashu-reserve, SimplicityOS 🌸 (Bitcoin env), RECUR joint key model:
# a Cashu mint's reserve is one coin whose state (melted_in_window,
# window_start, bal) is carried from spend to spend. Every spend is judged by
# the program before the co-signer signs.
#   melt   only under the mint's quote signature over the exact payment, at
#          most melt_cap per melt and velocity_cap per window
#   sweep  only to the cold vault, only above signed liabilities
#   exit   the last state leaves by its pre-signed recovery claim, offline
# Clock and records are fixture-signed (K, Q, Op, L); times are synthetic.
. "$HARNESS/lib.sh"; . "$DEMOS/simplicity-runner/e2e/lib.sh"
. "$DEMOS/simplicity-runner/e2e/recur.sh"
roles D1 D2 ColdVault EVIL
W=1800000000; T1=$((W + 600)); T2=$((W + 3700))
#       melted  window  bal
S0="[0, $W, 1000000]"            # funded by a user's mint-quote payment
S1="[150000, $W, 850000]"        # after melt 150k to D1
SV="[350000, $W, 650000]"        # what a 200k melt would claim (over velocity)
S2="[150000, $T2, 700000]"       # window rolled, melt 150k to D2
S3="[250000, $T2, 600000]"       # sweep 100k to the cold vault
SC="[200000, $T2, 650000]"       # what a 50k sweep to EVIL would claim
# meltv MELTED WS BAL X DEST MELTED' WS' T [QUOTE_FIELDS_JSON | none]
meltv() {
	local f=${9:-'{"quote_id": "q-0"}'} q=""
	[[ "$f" != none ]] && q="{\"kind\": \"party_sig\", \"signer\": \"Q\", \"message\": \"melt\", \"fields\": $f},"
	echo "{\"path\": \"melt\", \"funding\": {\"value\": $3, \"params\": {\"spent_in_window\": $1, \"window_start\": $2}}, \"tx\": {\"logical_outputs\": [{\"value\": $4, \"to\": \"ark:$5\"}, {\"value\": $(( $3 - $4 )), \"to\": \"self(s=$6,w=$7)\"}]}, \"evidence\": [$q {\"kind\": \"clock_attestation\", \"signer\": \"K\", \"message\": \"clock\", \"fields\": {\"t\": $8}}], \"context\": {\"clock\": {\"now\": $8, \"source\": \"attestor:K\"}}}"
}
# sweepv MELTED WS BAL X DEST MELTED' WS' T LIAB LT
sweepv() {
	echo "{\"path\": \"sweep\", \"funding\": {\"value\": $3, \"params\": {\"spent_in_window\": $1, \"window_start\": $2}}, \"tx\": {\"logical_outputs\": [{\"value\": $4, \"to\": \"ark:$5\"}, {\"value\": $(( $3 - $4 )), \"to\": \"self(s=$6,w=$7)\"}]}, \"evidence\": [{\"kind\": \"party_sig\", \"signer\": \"Op\", \"message\": \"sweep\"}, {\"kind\": \"liabilities\", \"signer\": \"L\", \"message\": \"liabilities\", \"fields\": {\"liab\": $9, \"t\": ${10}}}, {\"kind\": \"clock_attestation\", \"signer\": \"K\", \"message\": \"clock\", \"fields\": {\"t\": $8}}], \"context\": {\"clock\": {\"now\": $8, \"source\": \"attestor:K\"}}}"
}
if recur_init "{\"D1\": \"${SCRIPT[D1]}\", \"D2\": \"${SCRIPT[D2]}\", \"ColdVault\": \"${SCRIPT[ColdVault]}\", \"EVIL\": \"${SCRIPT[EVIL]}\"}" "[$S0, $S1, $SV, $S2, $S3, $SC]"; then
	fact reserve_states "[$S0, $S1, $S2, $S3]"
	recur_fund 0 1000000 r0-mint-quote-deposit-into-reserve
	check r0-reserve-recoverable sd rholder recoverable
	# --- melt-only (C1)
	recur_spend "$S0" "$(meltv 0 $W 1000000 150000 EVIL 150000 $W $T1 none)"
	prefuse r1-drain-without-quote recur_send 1 EVIL 150000
	recur_spend "$S0" "$(meltv 0 $W 1000000 150000 EVIL 150000 $W $T1 '{"quote_id": "q-1", "signed_to": "ark:D1"}')"
	prefuse r1-quote-for-D1-replayed-to-EVIL recur_send 1 EVIL 150000
	recur_spend "$S0" "$(meltv 0 $W 1000000 150000 D1 150000 $W $T1 '{"quote_id": "q-1", "signed_value": 100000}')"
	prefuse r1-quote-for-100k-used-for-150k recur_send 1 D1 150000
	recur_spend "$S0" "$(meltv 0 $W 1000000 150000 D1 150000 $W $T1 '{"quote_id": "q-1"}')"
	try r1-melt-150k-to-D1 accept recur_send 1 D1 150000
	assert_eq "$(spendable wD1)" 150000 r1-D1-received-150k
	assert_eq "$(spendable rholder)" 850000 r1-reserve-850k
	# --- velocity (C2)
	recur_spend "$S1" "$(meltv 150000 $W 850000 200000 D2 350000 $W $T1 '{"quote_id": "q-2"}')"
	prefuse r2-melt-200k-over-velocity recur_send 2 D2 200000
	recur_spend "$S1" "$(meltv 150000 $W 850000 150000 D2 150000 $T2 $T2 '{"quote_id": "q-2"}')"
	try r2-melt-150k-after-window-rolled accept recur_send 3 D2 150000
	assert_eq "$(spendable rholder)" 700000 r2-reserve-700k
	# --- sweeps (C5) and the solvency floor (C4)
	recur_spend "$S2" "$(sweepv 150000 $T2 700000 100000 ColdVault 250000 $T2 $T2 650000 $((T2 - 60)))"
	prefuse r3-sweep-below-floor recur_send 4 ColdVault 100000
	recur_spend "$S2" "$(sweepv 150000 $T2 700000 50000 EVIL 200000 $T2 $T2 100000 $((T2 - 60)))"
	prefuse r3-sweep-to-EVIL recur_send 5 EVIL 50000
	recur_spend "$S2" "$(sweepv 150000 $T2 700000 100000 ColdVault 250000 $T2 $T2 550000 $((T2 - 60)))"
	try r3-sweep-100k-above-floor accept recur_send 4 ColdVault 100000
	assert_eq "$(spendable wColdVault)" 100000 r3-cold-vault-100k
	assert_eq "$(spendable rholder)" 600000 r3-reserve-600k
	check r3-reserve-recoverable sd rholder recoverable
	fact recur_evidence_log "$(tail -n 40 spend.evidence.log 2>/dev/null | python3 -c 'import sys,json; print(json.dumps([l.strip() for l in sys.stdin]))')"
	# --- the mint goes silent: the reserve exits by its pre-signed claim
	recur_exit r4-reserve-exits-offline
	assert_ge "$(received "$RPAYOUT")" 600000 r4-claim-paid-l1
else
	step r0-recur-setup accept refuse "recur setup failed"
fi
members_refused; finish
