# integration-mint/ark/route/env.sh: source me inside integration's nix shell. The Ark reserve route stack:
# a regtest Ark at port offset 740 = 19900-19939 (bitcoind 19900-19902, postgres 19903, captaind 19904-19906,
# watchmand 19907, sdemo receive 19909, co-signer zk-off 19939, prunesrv 19938). STOCK captaind/watchmand
# (cashu-simplicityos' binaries); the co-signer is this route's demo-cosigner (build/target/demos). Same
# captaind mnemonic and co-signer root seed as integration/ (copied), so A and K are the ones the circuits pin.
#   . env.sh            the stack must be up (brings the co-signer cell up, exports its identity)
#   . env.sh --no-stack paths only
ROUTE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZK="$(cd "$ROUTE/../../.." && pwd)"
IINT=$ZK/integration
export ROUTE ZK IINT INT=$ROUTE
export PATH="$IINT/bin:$ZK/toolchain/node_modules/.bin:$PATH"
export QS_PORT_OFFSET=740 QS_CELL=zk-off
export ZK_VIEW_DUMP=$ROUTE/build/views RECEIPTS=$ROUTE/receipts
export SG=$ZK/vendor/simple-groth16
export ZK_BLIND_STORE=$ROUTE/build/blind-store ZK_RESERVE_STATE=$ROUTE/build/reserves.json
export ZK_BLIND_VIEW_HELPER=$ROUTE/l2/cosigner_view.py
export ZK_RECV_LOG=$ROUTE/build/cosigner-received.jsonl ZK_BLIND_LOG=$ROUTE/build/cosigner-blind.jsonl
export ZK_BLIND_OWN_CMR=$(cat "$IINT/l2/build/own.cmr" 2>/dev/null)          # integration's plain blind coins only
export ZK_RESERVE_DEV_CLOCK=${ZK_RESERVE_DEV_CLOCK:-1}                         # M1's synthetic times (regtest)
export PRUNESRV_PORT=19938
export ZK_BLIND_WALLET=$ROUTE/l2/blindwallet.py
export PROVER=${PROVER:-rapidsnark}
# a short workspace path (postgres' unix socket path must stay under 103 bytes): ~/simplicityos-zk/.rq -> build/shepherd/.quickstart
[[ -L "$ZK/.rq" ]] || ln -sfn "$ROUTE/build/shepherd/.quickstart" "$ZK/.rq"
export QS_WS=$ZK/.rq
. "$ROUTE/build/shepherd/quickstart/common.sh"
export COSIGNER_EXEC=$ROUTE/build/target/demos/release/demo-cosigner
export SDEMO=$IINT/build/target/demos/debug/sdemo                              # the driver with the blind custody overlay
export ZK_RESERVE_ENGINE=$("$COSIGNER_EXEC" engines --engines simplicityos-zk | python3 -c 'import json,sys; print([e.split()[1] for e in json.load(sys.stdin) if e.startswith("simplicity-btc-zk-reserve")][0])')
export ZK_BLIND_ENGINE=$ZK_RESERVE_ENGINE                                      # the custody routes reserve keys to the helper
if [[ "${1:-}" != --no-stack ]]; then
	[[ -f "$HARNESS_RUN/stack.json" ]] || { echo "no route stack: run route/up.sh" >&2; return 1; }
	. "$HARNESS/env.sh"
	url=$("$HARNESS/cell.sh" "$QS_CELL" up) || { echo "co-signer $QS_CELL did not come up" >&2; return 1; }
	export CELL=$QS_CELL COSIGNER_URL=$url CELL_RUN=$HARNESS_RUN/cells/$QS_CELL
	export COSIGNER_ROOT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["xpub"])' "$CELL_RUN/identity.json")
fi
