#!/usr/bin/env bash
# integration-frost/setup.sh: the scratch build area, read-only on its sources.
#   build/shepherd       rsync copy of ~/cashu-simplicityos/.demo/shepherd (sources only)
#   build/target/demos   APFS clone of integration/build/target/demos (deps already built there),
#                        so the overlaid demo-cosigner rebuilds only its own crate
# then overlay/apply.sh and the co-signer build (takes ~/simplicityos-zk/.heavy.lock).
# captaind, watchmand and the wallet driver (sdemo) are cashu-simplicityos' binaries, run as-is.
set -euo pipefail
FRO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -n "${ZK_IN_NIX:-}" ]] || { cd "$FRO"; exec nix develop "path:$FRO/nixenv" -c env ZK_IN_NIX=1 bash "$FRO/setup.sh" "$@"; }
SRC=${CS_SHEPHERD:-$HOME/cashu-simplicityos/.demo/shepherd}
mkdir -p "$FRO/build/target"
rsync -a --exclude /.quickstart/target --exclude /.quickstart/run --exclude /.quickstart/receipts \
	--exclude /.quickstart/logs --exclude 'target/' --exclude /.quickstart/qs.env "$SRC/" "$FRO/build/shepherd/"
[[ -d "$FRO/build/target/demos" ]] || /bin/cp -c -R "$FRO/../integration/build/target/demos" "$FRO/build/target/demos"
"$FRO/overlay/apply.sh"
. "$FRO/env.sh" --no-stack
cat > "$FRO/build/shepherd/.quickstart/qs.env" <<QS
export QS_BARK_TARGET=$SRC/.quickstart/target/bark
export QS_DEMOS_TARGET=$FRO/build/target/demos
export CAPTAIND_EXEC=$SRC/.quickstart/target/bark/debug/captaind
export WATCHMAND_EXEC=$SRC/.quickstart/target/bark/debug/watchmand
export COSIGNER_EXEC=$FRO/build/target/demos/release/demo-cosigner
export SDEMO=$SRC/.quickstart/target/demos/debug/sdemo
export BITCOIND_EXEC=$(command -v bitcoind)
export BITCOIN_CLI_EXEC=$(command -v bitcoin-cli)
export POSTGRES_BINS=$(dirname "$(command -v postgres)")
QS
B=$FRO/build/target/demos/release/demo-cosigner
if [[ ! -f "$FRO/build/cosigner.built" || "$FRO/overlay/apply.sh" -nt "$FRO/build/cosigner.built" ]]; then
	until mkdir "$HOME/simplicityos-zk/.heavy.lock" 2>/dev/null; do echo "waiting for .heavy.lock"; sleep 20; done
	trap 'rmdir "$HOME/simplicityos-zk/.heavy.lock"' EXIT
	(cd "$FRO/build/shepherd/plugins/shepherd-demos/harness/cosigner" && PATH=$RUST_1_98_BIN:$PATH CARGO_NET_GIT_FETCH_WITH_CLI=true \
		CARGO_TARGET_DIR="$FRO/build/target/demos" cargo build --release --offline 2>&1 | grep -E "^error|Finished|^warning: unused" | tail -5)
	rmdir "$HOME/simplicityos-zk/.heavy.lock"; trap - EXIT
	touch "$FRO/build/cosigner.built"
fi
"$B" engines --engines simplicityos-zk
"$B" engines --engines permissive-zk | grep -c . | sed 's/^/permissive-zk engines: /'
