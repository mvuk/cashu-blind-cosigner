#!/usr/bin/env bash
# integration/setup.sh: make the scratch build area from the cashu-simplicityos stack, read-only.
#   build/shepherd       rsync copy of ~/cashu-simplicityos/.demo/shepherd (sources only, no target/run)
#   build/target/demos   APFS clone (cp -c) of its co-signer target dir, so the overlaid co-signer
#                        builds incrementally
# then overlay/apply.sh and the co-signer build (takes ~/simplicityos-zk/.heavy.lock).
# captaind, watchmand and the wallet driver (sdemo) are the cashu-simplicityos binaries, run as-is.
set -euo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/setup.sh" "$@"; }
SRC=${CS_SHEPHERD:-$HOME/cashu-simplicityos/.demo/shepherd}
mkdir -p "$INT/build/target"
rsync -a --exclude /.quickstart/target --exclude /.quickstart/run --exclude /.quickstart/receipts \
	--exclude /.quickstart/logs --exclude 'target/' --exclude /.quickstart/qs.env "$SRC/" "$INT/build/shepherd/"
[[ -d "$INT/build/target/demos" ]] || cp -c -R "$SRC/.quickstart/target/demos" "$INT/build/target/demos"
"$INT/overlay/apply.sh"
. "$INT/env.sh" --no-stack
cat > "$INT/build/shepherd/.quickstart/qs.env" <<QS
export QS_BARK_TARGET=$SRC/.quickstart/target/bark
export QS_DEMOS_TARGET=$INT/build/target/demos
export CAPTAIND_EXEC=$SRC/.quickstart/target/bark/debug/captaind
export WATCHMAND_EXEC=$SRC/.quickstart/target/bark/debug/watchmand
export COSIGNER_EXEC=$INT/build/target/demos/release/demo-cosigner
export SDEMO=$SRC/.quickstart/target/demos/debug/sdemo
export BITCOIND_EXEC=$(command -v bitcoind)
export BITCOIN_CLI_EXEC=$(command -v bitcoin-cli)
export POSTGRES_BINS=$(dirname "$(command -v postgres)")
QS
if [[ ! -x "$INT/build/target/demos/release/demo-cosigner" || "$INT/overlay/cosigner/zk_engine.rs" -nt "$INT/build/target/demos/release/demo-cosigner" ]]; then
	until mkdir "$HOME/simplicityos-zk/.heavy.lock" 2>/dev/null; do echo "waiting for .heavy.lock"; sleep 20; done
	trap 'rmdir "$HOME/simplicityos-zk/.heavy.lock"' EXIT
	(cd "$INT/build/shepherd/plugins/shepherd-demos/harness/cosigner" && PATH=$RUST_1_98_BIN:$PATH CARGO_NET_GIT_FETCH_WITH_CLI=true \
		CARGO_TARGET_DIR="$INT/build/target/demos" cargo build --release --offline 2>&1 | grep -E "^error|Finished" | tail -3)
fi
"$INT/build/target/demos/release/demo-cosigner" engines --engines simplicityos-zk
