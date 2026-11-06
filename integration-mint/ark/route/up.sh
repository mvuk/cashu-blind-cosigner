#!/usr/bin/env bash
# route/up.sh: the route's regtest Ark (ports 19900-19939, see env.sh). First run: a fresh run dir that keeps only
# captaind's mnemonic and the co-signer root seed copied from integration/ (so A and K match the circuits).
set -euo pipefail
ROUTE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$ROUTE"; exec nix develop "path:$ROUTE/../../../integration/nixenv" -c env ZK_IN_NIX=1 bash "$ROUTE/up.sh" "$@"; }
QS=$ROUTE/build/shepherd/.quickstart
if [[ ! -f "$QS/run/.route-fresh" ]]; then
	keep=$(mktemp -d); cp "$QS/run/captaind/data/mnemonic" "$keep/mnemonic"; cp "$QS/run/cells/zk-off/root.seed" "$keep/root.seed"
	rm -rf "$QS/run"; mkdir -p "$QS/run/captaind/data" "$QS/run/cells/zk-off"
	cp "$keep/mnemonic" "$QS/run/captaind/data/mnemonic"; cp "$keep/root.seed" "$QS/run/cells/zk-off/root.seed"; rm -rf "$keep"
	touch "$QS/run/.route-fresh"
fi
python3 - "$QS/qs.env" "$ROUTE" <<'PY2'
import re, sys
p, r = sys.argv[1:3]; s = open(p).read()
s = re.sub(r'(?m)^export QS_DEMOS_TARGET=.*$', f'export QS_DEMOS_TARGET={r}/build/target/demos', s)
s = re.sub(r'(?m)^export COSIGNER_EXEC=.*$', f'export COSIGNER_EXEC={r}/build/target/demos/release/demo-cosigner', s)
open(p, 'w').write(s)
PY2
. "$ROUTE/env.sh" --no-stack
mkdir -p "$ZK_VIEW_DUMP" "$RECEIPTS" "$ZK_BLIND_STORE"
(cd "$ROUTE/build/shepherd" && QS_SKIP_BUILD=1 ./quickstart/up.sh)
. "$ROUTE/env.sh"
echo "PASS up: ark $ARK_URL, co-signer $COSIGNER_URL, reserve engine $ZK_RESERVE_ENGINE"
