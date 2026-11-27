#!/usr/bin/env bash
# integration/run-l2.sh: Level 2 (blind co-signing) against the LIVE regtest co-signer: PROTOTYPE.
# What runs here: the blind view (one OP_RETURN output with the blinded challenge, no Ark transaction)
# is judged by the regtest co-signer process's own engine registry (POST /engine/evaluate on zk-off),
# ZK tier engine, universal verifier with the policy commitment pinned:
#     accept      the session's proof on its own blind view
#     ceiling     the same under the stock engine id (40,000 WU)
#     tampered-c  the blind view with one byte of c changed (a challenge the proof is not for)
#     cross       another session's proof on this blind view
# for the flat sessions (level2-blind/build/s1, s2) and, when they exist, the nested-MuSig2 sessions
# (level2-blind/nested/build/n*.result.json, built by the nested lane).
# What does NOT run here: the blind SIGNING route. demo-cosigner has no route that signs a blinded
# challenge, and the bark wallet has no blind nonce flow; the signature half is level2-blind's Python
# dev co-signer. INTEGRATION-L2.md lists the exact route/API changes. captaind is unchanged either way.
set -uo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/run-l2.sh" "$@"; }
. "$INT/env.sh" || exit 1
. "$INT/lib/runlock.sh"
. "$INT/lib/common.sh" l2
L2=$ZK/level2-blind/build; N2=$ZK/level2-blind/nested/build
EV="python3 $INT/lib/l2eval.py $COSIGNER_URL"
fact cosigner "$COSIGNER_URL"; fact route "POST /engine/evaluate (engine-api/1, same registry the /v1 signing routes use)"
verdict() { j 'd["verdict"]' <<<"$1"; }
grade() { # NAME EXPECT(accept|refuse) RESULT_JSON
	local v; v=$(verdict "$3"); local got=refuse; [[ "$v" == accept ]] && got=accept
	step "$1" "$2" "$got" "$3"; fact "verdict_$1" "$3"; }
session() { # DIR NAME OTHER: run the four checks for one session
	local d=$1 n=$2 o=$3 cmr tx
	cmr=$(j 'd["program"]["bitcoin_cmr"]' < "$d/$n.result.json"); tx=$(j 'd["tx"]' < "$d/$n.cosigner_view.json")
	fact "session_$n" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({k: d.get(k) for k in ("app_hidden_from_cosigner", "program", "signed", "libsecp256k1_verifies", "cosigner_saw", "server_saw")}))' "$d/$n.result.json")"
	grade "$n-blind-view-accept" accept "$($EV "$ENGINE_ZK" "$cmr" "$tx" "$d/$n")"
	grade "$n-stock-engine-ceiling" refuse "$($EV "$ENGINE_STOCK" "$cmr" "$tx" "$d/$n")"
	local bad; bad=$(python3 -c 'import sys; t=bytearray.fromhex(sys.argv[1]); i=t.find(bytes.fromhex("6a4c"))+4; t[i]^=1; print(t.hex())' "$tx")
	grade "$n-tampered-c" refuse "$($EV "$ENGINE_ZK" "$cmr" "$bad" "$d/$n")"
	[[ -f "$d/$o.prog" ]] && grade "$n-cross-session-proof" refuse "$($EV "$ENGINE_ZK" "$cmr" "$tx" "$d/$o")"
	python3 - "$tx" > "blind-$n.json" <<'PY'
import sys
t = bytes.fromhex(sys.argv[1])
print('{"outputs": 1, "only_op_return": %s, "bytes": %d}' % ('true' if t.count(bytes.fromhex('6a4c')) == 1 else 'false', len(t)))
PY
	fact "blind_view_$n" "$(cat "blind-$n.json")"; }

say "flat blind Schnorr sessions (level2-blind)"
if [[ -f "$L2/s1.result.json" && -f "$L2/s1.prog" ]]; then session "$L2" s1 s2; else step flat-sessions-present accept refuse "no $L2/s1.result.json"; fi
say "nested MuSig2 sessions (level2-blind/nested, KeyAgg(KeyAgg(U,S),A) beside a stock captaind)"
found=0
for r in "$N2"/n*.result.json; do [[ -f "$r" ]] || continue; n=$(basename "$r" .result.json)
	[[ -f "$N2/$n.prog" && -f "$N2/$n.cosigner_view.json" ]] || continue
	other=$(ls "$N2"/n*.prog 2>/dev/null | grep -v "/$n.prog" | head -1); other=${other:+$(basename "$other" .prog)}
	session "$N2" "$n" "${other:-none}"; found=1; done
[[ $found == 1 ]] || fact nested "not ready: no level2-blind/nested/build/n*.result.json with .prog and .cosigner_view.json yet"
fact signing_route "not wired: see integration/INTEGRATION-L2.md"
finish
