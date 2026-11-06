#!/usr/bin/env bash
# integration/run-regress.sh: existing demos still behave the same on the overlaid co-signer (zk-off cell,
# engine set simplicityos-zk = stock SimplicityOS engines + the ZK tier). Programs that commit to the stock
# engine id 5040a12d… run exactly as before.
#   M0  shepherd quickstart tour (floor program coin: co-signed spend, refusal below the floor)   10/10 expected
#   M1  cashu-simplicityos' cashu-reserve program on Ark (RECUR reserve, melts/caps/velocity/floor/exit)
# Receipts are copied to integration/receipts/regress-*.json.
set -uo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/run-regress.sh" "$@"; }
. "$INT/env.sh" || exit 1
. "$INT/lib/runlock.sh"
SRC=${CS_SHEPHERD:-$HOME/cashu-simplicityos/.demo/shepherd}
mkdir -p "$INT/build/shepherd/.quickstart/target" "$RECEIPTS"
[[ -e "$INT/build/shepherd/.quickstart/target/srun" ]] || ln -s "$SRC/.quickstart/target/srun" "$INT/build/shepherd/.quickstart/target/srun"
export SIMPLICITY_BTC=$ENGINE_STOCK SRUN=$DEMOS/simplicity-runner/target/release/simplicity-demos SDEMO_CHANGE_SPLIT_FACTOR=1
rc=0
(cd "$INT/build/shepherd" && ./quickstart/demo.sh) > "$INT/build/regress-m0.log" 2>&1; r=$?
f=$(ls -t "$HARNESS_RECEIPTS"/quickstart/zk-off-*.json | head -1); cp "$f" "$RECEIPTS/regress-m0-quickstart-$(basename "$f")"
n=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["passed"], "/", d["total"], sep="")' "$f")
echo "$([[ $r == 0 ]] && echo PASS || echo FAIL) regress/m0-quickstart $n"; [[ $r == 0 ]] || rc=1
"$HARNESS/run.sh" cashu-reserve "$QS_CELL" --force > "$INT/build/regress-m1.log" 2>&1; r=$?
f=$(ls -t "$HARNESS_RECEIPTS"/*/cashu-reserve/"$QS_CELL".json 2>/dev/null | head -1)
[[ -n "$f" ]] && cp "$f" "$RECEIPTS/regress-m1-cashu-reserve-$QS_CELL-$(date +%Y%m%d-%H%M%S).json"
n=$([[ -n "$f" ]] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["passed"], "/", d["total"], sep="")' "$f")
echo "$([[ $r == 0 ]] && echo PASS || echo FAIL) regress/m1-cashu-reserve $n"; [[ $r == 0 ]] || rc=1
exit $rc
