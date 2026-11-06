# integration/lib/common.sh: the harness e2e env (as quickstart/demo.sh sets it) for one integration
# run, plus the harness helpers (wallet, fund, board, sd, try, step, fact, finish).
#   . lib/common.sh <run-id>      (inside the integration nix shell; env.sh already sourced)
RUN_ID=${1:?run id}
ts=$(date +%Y%m%d-%H%M%S)
export DEMO_ID=$RUN_ID DEMO_DIR=$INT
export RUN_DIR=$INT/build/runs/$RUN_ID-$ts
export RECEIPT_DIR=$RECEIPTS RECEIPT_JSON=$RECEIPTS/$RUN_ID-$ts.json
mkdir -p "$RUN_DIR/wallets" "$RECEIPT_DIR"
cd "$RUN_DIR"
. "$HARNESS/lib.sh"
say() { printf '\n\033[1m== %s\033[0m\n' "$*" >&2; }
# step wrapper that also prints a PASS/FAIL line on stdout
_orig_step=$(declare -f step | sed '1s/step/_harness_step/'); eval "$_orig_step"
step() { _harness_step "$@"; local g=FAIL; [[ "$2" == "$3" ]] && g=PASS; echo "$g $RUN_ID/$1 (expect $2, got $3)"; }
# the views the ZK engine judged since a mark (lines of $ZK_VIEW_DUMP/views.jsonl)
fact run_dir "$RUN_DIR"
views_mark() { wc -l < "$ZK_VIEW_DUMP/views.jsonl" 2>/dev/null | tr -d ' ' || echo 0; }
views_since() { tail -n +"$(( $1 + 1 ))" "$ZK_VIEW_DUMP/views.jsonl" 2>/dev/null; }
