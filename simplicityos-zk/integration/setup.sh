#!/usr/bin/env bash
# integration/setup.sh: make the scratch build area from the cashu-simplicityos stack, read-only.
#   build/shepherd       rsync copy of ~/cashu-simplicityos/.demo/shepherd (sources only, no target/run)
#   build/target/demos   APFS clone (cp -c; cp -a --reflink=auto on Linux) of its co-signer target dir, so the overlaid co-signer
#                        builds incrementally
# then overlay/apply.sh and the co-signer build (takes ~/simplicityos-zk/.heavy.lock).
# captaind, watchmand and the wallet driver (sdemo) are the cashu-simplicityos binaries, run as-is.
set -euo pipefail
INT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$INT"; exec nix develop "path:$INT/nixenv" -c env ZK_IN_NIX=1 bash "$INT/setup.sh" "$@"; }
SRC=${CS_SHEPHERD:-$HOME/cashu-simplicityos/.demo/shepherd}
LOCK=${ZK_HEAVY_LOCK:-$INT/../.heavy.lock}   # ~/simplicityos-zk/.heavy.lock on the Mac
# Cargo flags: offline by default (warm cache); ZK_CARGO_OFFLINE= (empty) for a fresh machine.
OFFLINE=${ZK_CARGO_OFFLINE---offline}
# Stock binaries from the source tree's own target dir when it has them; else built here (Linux, fresh machine)
BARK_T=$SRC/.quickstart/target/bark
[[ -x "$BARK_T/debug/captaind" ]] || BARK_T=$INT/build/target/bark
STOCK_SDEMO=$SRC/.quickstart/target/demos/debug/sdemo
[[ -x "$STOCK_SDEMO" ]] || STOCK_SDEMO=$INT/build/target/demos/debug/sdemo
clone() { if [[ $(uname) == Darwin ]]; then cp -c -R "$@"; else cp -a --reflink=auto "$@"; fi; }
mkdir -p "$INT/build/target"
rsync -a --exclude /.quickstart/target --exclude /.quickstart/run --exclude /.quickstart/receipts \
	--exclude /.quickstart/logs --exclude 'target/' --exclude /.quickstart/qs.env "$SRC/" "$INT/build/shepherd/"
if [[ ! -d "$INT/build/target/demos" ]]; then
	if [[ -d "$SRC/.quickstart/target/demos" ]]; then clone "$SRC/.quickstart/target/demos" "$INT/build/target/demos"; else mkdir -p "$INT/build/target/demos"; fi
fi
# captaind + watchmand (stock shepherd-bark), only when the source tree has no build of them
if [[ ! -x "$BARK_T/debug/captaind" || ! -x "$BARK_T/debug/watchmand" ]]; then
	(cd "$INT/build/shepherd/.quickstart/shepherd-bark" && CARGO_NET_GIT_FETCH_WITH_CLI=true CARGO_TARGET_DIR="$BARK_T" \
		cargo build --locked $OFFLINE --bin captaind --bin watchmand 2>&1 | grep -E "^error|Finished" | tail -3)
fi
"$INT/overlay/apply.sh"
. "$INT/env.sh" --no-stack
cat > "$INT/build/shepherd/.quickstart/qs.env" <<QS
export QS_BARK_TARGET=$BARK_T
export QS_DEMOS_TARGET=$INT/build/target/demos
export CAPTAIND_EXEC=$BARK_T/debug/captaind
export WATCHMAND_EXEC=$BARK_T/debug/watchmand
export COSIGNER_EXEC=$INT/build/target/demos/release/demo-cosigner
export SDEMO=$STOCK_SDEMO
export BITCOIND_EXEC=$(command -v bitcoind)
export BITCOIN_CLI_EXEC=$(command -v bitcoin-cli)
export POSTGRES_BINS=$(dirname "$(command -v postgres)")
QS
if [[ ! -x "$INT/build/target/demos/release/demo-cosigner" || "$INT/overlay/cosigner/blind.rs" -nt "$INT/build/target/demos/release/demo-cosigner" || "$INT/overlay/cosigner/zk_engine.rs" -nt "$INT/build/target/demos/release/demo-cosigner" ]]; then
	until mkdir "$LOCK" 2>/dev/null; do echo "waiting for .heavy.lock"; sleep 20; done; trap 'rmdir "$LOCK" 2>/dev/null' EXIT
	(cd "$INT/build/shepherd/plugins/shepherd-demos/harness/cosigner" && PATH=$RUST_1_98_BIN:$PATH CARGO_NET_GIT_FETCH_WITH_CLI=true \
		CARGO_TARGET_DIR="$INT/build/target/demos" cargo build --release $OFFLINE 2>&1 | grep -E "^error|Finished" | tail -3)
	rmdir "$LOCK"
fi
# Level 2 wallet side: the custody overlay on a scratch hub copy, and the driver built against it
"$INT/overlay/wallet/apply.sh"
if [[ ! -x "$INT/build/target/demos/debug/sdemo" || "$INT/overlay/wallet/apply.sh" -nt "$INT/build/target/demos/debug/sdemo" ]]; then
	until mkdir "$LOCK" 2>/dev/null; do echo "waiting for .heavy.lock"; sleep 20; done; trap 'rmdir "$LOCK" 2>/dev/null' EXIT
	(cd "$INT/build/shepherd/plugins/shepherd-demos/harness/driver" && CARGO_NET_GIT_FETCH_WITH_CLI=true \
		CARGO_TARGET_DIR="$INT/build/target/demos" cargo build $OFFLINE 2>&1 | grep -E "^error|Finished" | tail -3)
	rmdir "$LOCK"
fi
[[ -x "$INT/tools/prunesrv/target/release/prunesrv" ]] || (cd "$INT/tools/prunesrv" && cargo build --release $OFFLINE 2>&1 | tail -1)
# Level 2 circuits (pinned to this co-signer's root key and this captaind's key; ~10 min each under the lock):
#   l2/gen_tables.py <K> <A>; l2/setup.sh; l2/setup_own.sh   (run from ~/simplicityos-zk's nix shell)
"$INT/build/target/demos/release/demo-cosigner" engines --engines simplicityos-zk
