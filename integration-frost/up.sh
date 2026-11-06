#!/usr/bin/env bash
# integration-frost/up.sh: a regtest Ark for the ZK FROST panel cells: bitcoind, postgres, STOCK captaind +
# watchmand (cashu-simplicityos' binaries, unmodified), and the $QS_CELL panel (default zkf-on, 2-of-3).
set -euo pipefail
FRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$FRO"; exec nix develop "path:$FRO/nixenv" -c env ZK_IN_NIX=1 bash "$FRO/up.sh" "$@"; }
[[ -f "$FRO/build/cosigner.built" ]] || "$FRO/setup.sh"
. "$FRO/env.sh" --no-stack
mkdir -p "$ZK_VIEW_DUMP" "$RECEIPTS"
(cd "$FRO/build/shepherd" && QS_SKIP_BUILD=1 ./quickstart/up.sh)
. "$FRO/env.sh"
echo "PASS up: ark $ARK_URL, panel $COSIGNER_URL ($COSIGNER_MODE $PANEL_T-of-$PANEL_N)"
