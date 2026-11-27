#!/usr/bin/env bash
# integration/up.sh: a regtest Ark for simplicityos-zk, beside (not on) cashu-simplicityos' stack:
# bitcoind, postgres, STOCK captaind + watchmand (cashu-simplicityos' binaries, unmodified), and the
# zk-off co-signer (the overlaid demo-cosigner with the ZK tier engine). Ports 19700-19739.
set -euo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/up.sh" "$@"; }
[[ -x "$INT/build/target/demos/release/demo-cosigner" ]] || "$INT/setup.sh"
. "$INT/env.sh" --no-stack
mkdir -p "$ZK_VIEW_DUMP" "$RECEIPTS"
(cd "$INT/build/shepherd" && QS_SKIP_BUILD=1 ./quickstart/up.sh)
. "$INT/env.sh"
echo "PASS up: ark $ARK_URL, co-signer $COSIGNER_URL ($COSIGNER_MODE), engines: $("$COSIGNER_EXEC" engines --engines simplicityos-zk | tr -d '\n ')"
