# integration-mint/env.sh: paths and ports (19800-19849). Sourced by the scripts, inside ~/simplicityos-zk's nix shell.
IM="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ZK="$(cd "$IM/.." && pwd)"
export IM ZK
BTCBIN=/nix/store/ryajjh6ifbkpqr64wsyjkppxfjxadm5f-bitcoind-32.1/bin
[[ -x $BTCBIN/bitcoind ]] || BTCBIN=$(dirname "$(command -v bitcoind)")   # not that Mac store path: the flake's bitcoind
export BITCOIND=$BTCBIN/bitcoind
BCLI() { "$BTCBIN/bitcoin-cli" -regtest -rpcport=19800 -rpcuser=demos -rpcpassword=demos "$@"; }
export BTC_DIR=$IM/build/bitcoind PIDS=$IM/build/pids RECEIPTS=$IM/receipts
export PRUNESRV_BIN=$ZK/integration/tools/prunesrv/target/release/prunesrv
export PATH="$ZK/toolchain/node_modules/.bin:$PATH"
mkdir -p "$BTC_DIR" "$PIDS" "$RECEIPTS"
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
cosigner_up() {  # [dev-clock]
	[[ -f $PIDS/cosignerd ]] && kill -0 "$(cat $PIDS/cosignerd)" 2>/dev/null && return 0
	COSIGNER_DEV_CLOCK=${1:-0} nohup python3 "$IM/cosignerd.py" >> "$IM/build/cosignerd.log" 2>&1 & echo $! > "$PIDS/cosignerd"
	for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:19810/ && return 0; sleep 0.2; done; return 1
}
cosigner_down() { [[ -f $PIDS/cosignerd ]] && kill "$(cat $PIDS/cosignerd)" 2>/dev/null; rm -f "$PIDS/cosignerd"; sleep 0.5; }
