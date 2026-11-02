# scripts/env.sh: source me (inside `nix develop`). The shepherd quickstart's
# settings plus the co-signer cell, as quickstart/demo.sh sets them.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CS_ROOT=$ROOT CS_RUN=$ROOT/.demo/run
export QS_CELL=${QS_CELL:-simplicity-off}
. "$ROOT/.demo/shepherd/quickstart/common.sh"
[[ -f "$HARNESS_RUN/stack.json" ]] || { echo "no stack: run scripts/up.sh first" >&2; return 1; }
. "$HARNESS/env.sh"
url=$("$HARNESS/cell.sh" "$QS_CELL" up) || { echo "co-signer $QS_CELL did not come up" >&2; return 1; }
export CELL=$QS_CELL COSIGNER_URL=$url CELL_RUN=$HARNESS_RUN/cells/$QS_CELL
export ENGINE=$(cellget "$CELL" engine) FROST=$(cellget "$CELL" frost) TOPOLOGY=$(cellget "$CELL" topology)
export COSIGNER_ROOT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["xpub"])' "$CELL_RUN/identity.json")
export COSIGNER_MODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mode"])' "$CELL_RUN/identity.json")
export SIMPLICITY_BTC=5040a12dc40d9da76500502ce0105fd26ede16c4ec00ad0c6f5a872fe66b711a
export SRUN=$DEMOS/simplicity-runner/target/release/simplicity-demos
export SDEMO_CHANGE_SPLIT_FACTOR=1
export CDK_MINTD=$ROOT/.demo/target-cdk/release/cdk-mintd
export ARK_CASHU=$ROOT/ark-cashu/target/release/ark-cashu
export PROTO=$ROOT/.demo/cdk/crates/cdk-payment-processor/src/proto/payment_processor.proto
