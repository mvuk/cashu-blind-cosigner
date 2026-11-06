# integration/env.sh: source me inside the integration nix shell (scripts re-exec into it).
#   . env.sh            the stack must be up: also brings the zk-off co-signer up and exports its identity
#   . env.sh --no-stack paths only
# A second stack beside cashu-simplicityos' live one: port offset 540 = 19700-19739
# (bitcoind 19700-19702, postgres 19703, captaind 19704-19706, watchmand 19707, sdemo receive 19709,
# co-signer zk-off 19739). Regtest only.
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZK="$(cd "$INT/.." && pwd)"
export INT ZK
export PATH="$INT/bin:$ZK/toolchain/node_modules/.bin:$PATH"
export QS_PORT_OFFSET=${QS_PORT_OFFSET:-540}
export QS_CELL=${QS_CELL:-zk-off}
export ZK_VIEW_DUMP=$INT/build/views
export RECEIPTS=$INT/receipts
export BTCPRUNE=$ZK/tools/btcprune/target/release/btcprune
export SG=$ZK/vendor/simple-groth16
# Level 2 (blind route): the co-signer's persisted nonce store, its view helper, and verbatim request logs
export ZK_BLIND_STORE=$INT/build/blind-store
export ZK_BLIND_VIEW_HELPER=$INT/l2/cosigner_view.py
export ZK_RECV_LOG=$INT/build/cosigner-received.jsonl
export ZK_BLIND_LOG=$INT/build/cosigner-blind.jsonl
# the co-signer's ownership-attestation verifier (l2/build/own.cmr, made by run-l2-blind.sh)
export ZK_BLIND_OWN_CMR=$(cat "$INT/l2/build/own.cmr" 2>/dev/null)
# engine ids: the stock 🌸 engine (40,000 WU) and the ZK tier (60,000 WU)
export ENGINE_STOCK=5040a12dc40d9da76500502ce0105fd26ede16c4ec00ad0c6f5a872fe66b711a
export ENGINE_ZK=d8af971fa3482314513896215bc07505ceaa6960fe682b589627bcc0c753eac0
. "$INT/build/shepherd/quickstart/common.sh"
if [[ "${1:-}" != --no-stack ]]; then
	[[ -f "$HARNESS_RUN/stack.json" ]] || { echo "no integration stack: run integration/up.sh" >&2; return 1; }
	. "$HARNESS/env.sh"
	url=$("$HARNESS/cell.sh" "$QS_CELL" up) || { echo "co-signer $QS_CELL did not come up" >&2; return 1; }
	export CELL=$QS_CELL COSIGNER_URL=$url CELL_RUN=$HARNESS_RUN/cells/$QS_CELL
	export ENGINE=$(cellget "$CELL" engine) FROST=$(cellget "$CELL" frost) TOPOLOGY=$(cellget "$CELL" topology)
	export COSIGNER_ROOT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["xpub"])' "$CELL_RUN/identity.json")
	export COSIGNER_MODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mode"])' "$CELL_RUN/identity.json")
fi
