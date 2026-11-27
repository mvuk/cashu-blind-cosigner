#!/usr/bin/env bash
# route/setup.sh: the route's scratch build area, made from integration/ (run integration/setup.sh first).
#   build/shepherd       copy of integration/build/shepherd (sources + qs.env; run/ only keeps captaind's
#                        mnemonic and the zk-off root seed, so A and K match the circuits; see up.sh)
#   build/target/demos   clone of integration/build/target/demos (deps already built there)
# then route/overlay/apply.sh (+ the reserve tier engine) and the route's demo-cosigner (release, Rust 1.98.1).
set -euo pipefail
ROUTE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$ROUTE"; exec nix develop "path:$ROUTE/../../../integration/nixenv" -c env ZK_IN_NIX=1 bash "$ROUTE/setup.sh" "$@"; }
IINT="$(cd "$ROUTE/../../../integration" && pwd)"
OFFLINE=${ZK_CARGO_OFFLINE---offline}
clone() { if [[ $(uname) == Darwin ]]; then cp -c -R "$@"; else cp -a --reflink=auto "$@"; fi; }
[[ -d "$IINT/build/shepherd/plugins" ]] || { echo "no integration/build/shepherd: run integration/setup.sh" >&2; exit 1; }
mkdir -p "$ROUTE/build/target"
rsync -a --exclude /.quickstart/run --exclude /.quickstart/receipts --exclude /.quickstart/logs --exclude 'target/' \
	"$IINT/build/shepherd/" "$ROUTE/build/shepherd/"
QI=$IINT/build/shepherd/.quickstart/run QR=$ROUTE/build/shepherd/.quickstart/run
for f in captaind/data/mnemonic cells/zk-off/root.seed; do
	[[ -f "$QR/$f" ]] && continue
	if [[ -f "$QI/$f" ]]; then mkdir -p "$(dirname "$QR/$f")"; cp "$QI/$f" "$QR/$f"
	else echo "warning: no $QI/$f (the circuits pin A/K from the Mac's run dir; copy it before route/up.sh)" >&2; fi
done
[[ -d "$ROUTE/build/target/demos" ]] || clone "$IINT/build/target/demos" "$ROUTE/build/target/demos"
"$ROUTE/overlay/apply.sh"
B=$ROUTE/build/target/demos/release/demo-cosigner
S=$ROUTE/build/cosigner.built   # a stamp: the cloned target already holds integration's (reserve-less) binary
if [[ ! -f "$S" || "$ROUTE/overlay/apply.sh" -nt "$S" || "$ROUTE/overlay/cosigner/blind.rs" -nt "$S" || "$ROUTE/overlay/cosigner/zk_engine.rs" -nt "$S" ]]; then
	(cd "$ROUTE/build/shepherd/plugins/shepherd-demos/harness/cosigner" && PATH=$RUST_1_98_BIN:$PATH CARGO_NET_GIT_FETCH_WITH_CLI=true \
		CARGO_TARGET_DIR="$ROUTE/build/target/demos" cargo build --release $OFFLINE 2>&1 | grep -E "^error|Finished" | tail -3)
	touch "$S"
fi
"$B" engines --engines simplicityos-zk
