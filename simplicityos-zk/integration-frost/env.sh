# integration-frost/env.sh: source me inside the integration-frost nix shell (scripts re-exec into it).
#   . env.sh            the stack must be up: also brings the $QS_CELL panel up and exports its identity
#   . env.sh --no-stack paths only
# A third regtest stack (beside cashu-simplicityos' and integration/'s): port offset 580 = 19740-19799
# (bitcoind 19740-19742, postgres 19743, captaind 19744-19746, watchmand 19747, sdemo receive 19749,
#  cell zkf-on 19780 + members 19781-19783, zkf-on-3of5 19785 + members 19786-19790, prunesrv 19798).
# Regtest only. captaind is cashu-simplicityos' stock binary, unmodified.
FRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZK="$(cd "$FRO/.." && pwd)"
INT=$FRO   # lib/common.sh and lib/*.py use $INT as "this integration dir"
export FRO ZK INT
export PATH="$FRO/bin:$ZK/toolchain/node_modules/.bin:$PATH"
export QS_PORT_OFFSET=580
export QS_CELL=${QS_CELL:-zkf-on}
export ZK_VIEW_DUMP=$FRO/build/views
export RECEIPTS=$FRO/receipts
export BTCPRUNE=$ZK/tools/btcprune/target/release/btcprune
export SG=$ZK/vendor/simple-groth16
export PRUNESRV_PORT=19798
export ENGINE_STOCK=5040a12dc40d9da76500502ce0105fd26ede16c4ec00ad0c6f5a872fe66b711a
export ENGINE_ZK=d8af971fa3482314513896215bc07505ceaa6960fe682b589627bcc0c753eac0
. "$FRO/build/shepherd/quickstart/common.sh"
if [[ "${1:-}" != --no-stack ]]; then
	[[ -f "$HARNESS_RUN/stack.json" ]] || { echo "no integration-frost stack: run integration-frost/up.sh" >&2; return 1; }
	. "$HARNESS/env.sh"
	url=$("$HARNESS/cell.sh" "$QS_CELL" up) || { echo "panel $QS_CELL did not come up" >&2; return 1; }
	export CELL=$QS_CELL COSIGNER_URL=$url CELL_RUN=$HARNESS_RUN/cells/$QS_CELL
	export ENGINE=$(cellget "$CELL" engine) FROST=$(cellget "$CELL" frost) TOPOLOGY=$(cellget "$CELL" topology)
	export PANEL_N=$(cellget "$CELL" n) PANEL_T=$(cellget "$CELL" t)
	export COSIGNER_ROOT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["xpub"])' "$CELL_RUN/identity.json")
	export COSIGNER_MODE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mode"])' "$CELL_RUN/identity.json")
fi
