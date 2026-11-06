#!/usr/bin/env bash
# integration-mint/ark/route/blindpay.sh: BLINDPAY (BLINDPAY.md) with BLINDPAY_BACKEND=ark | onchain-dev.
#   ark: enters integration's nix shell and the route stack's env (route/up.sh first); onchain-dev: as integration-mint/blindpay.sh.
R="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${BLINDPAY_BACKEND:-onchain-dev}" == ark ]]; then
	[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$R" && exec nix develop "path:$R/../../../integration/nixenv" -c env ZK_IN_NIX=1 bash "$R/blindpay.sh" "$@"; }
	. "$R/env.sh" >/dev/null 2>&1 || { echo '{"status":"error","backend":"ark","reason":"no route stack: route/up.sh"}'; exit 2; }
	exec python3 "$R/blindpay.py" "$@"
fi
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$R/../../.." && exec nix develop -c env ZK_IN_NIX=1 python3 "$R/blindpay.py" "$@"; }
exec python3 "$R/blindpay.py" "$@"
