# m2m3/lib-mint.sh: source me. Starts zk_arkoor_processor + cdk-mintd (cashu-simplicityos' built binaries,
# unmodified) in $RUN_DIR. Ports: processor 19850, mint 19860. Needs: BLINDPAY, RUN_DIR.
M2M3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ZK="$(cd "$M2M3/../.." && pwd)"   # ~/simplicityos-zk on the Mac
CS=${CS:-$(cd "$ZK/.." && pwd)/cashu-simplicityos}   # ~/cashu-simplicityos on the Mac; the sibling subtree here
export CDK_MINTD=$CS/.demo/target-cdk/release/cdk-mintd
export ARK_CASHU=$CS/ark-cashu/target/release/ark-cashu
export PROTO=$CS/.demo/cdk/crates/cdk-payment-processor/src/proto/payment_processor.proto
PPORT=19850; MPORT=19860; MINT=http://127.0.0.1:$MPORT
mint_pids=()
mint_up() {
	mkdir -p "$RUN_DIR/mint" "$RUN_DIR/state"
	MINT_DIR=$RUN_DIR/mint STATE_DIR=$RUN_DIR/state PROCESSOR_ADDR=127.0.0.1:$PPORT \
		python3 "$M2M3/zk_arkoor_processor.py" > /dev/null 2> "$RUN_DIR/processor.log" & mint_pids+=($!)
	echo $! > "$M2M3/run/processor.pid"
	cat > "$RUN_DIR/mint/config.toml" <<TOML
[info]
url = "$MINT/"
listen_host = "127.0.0.1"
listen_port = $MPORT
mnemonic = "env:CDK_MINTD_MNEMONIC"

[mint_info]
name = "simplicityos-zk demo mint"
description = "reserve under the blind ZK reserve program (regtest)"

[database]
engine = "sqlite"

[payment_backend]
backend = "grpcprocessor"
unit = "sat"

[grpc_processor]
supported_units = ["sat"]
address = "127.0.0.1"
port = $PPORT
allow_insecure = true
TOML
	sleep 3
	export CDK_MINTD_MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	"$CDK_MINTD" --work-dir "$RUN_DIR/mint" config init --new-mint --file "$RUN_DIR/mint/config.toml" > "$RUN_DIR/mint.log" 2>&1 || return 1
	"$CDK_MINTD" --work-dir "$RUN_DIR/mint" --enable-logging >> "$RUN_DIR/mint.log" 2>&1 & mint_pids+=($!)
	echo $! > "$M2M3/run/mint.pid"
	for i in $(seq 60); do curl -sf "$MINT/v1/info" >/dev/null && return 0; sleep 1; done
	return 1
}
mint_down() { for p in "${mint_pids[@]}"; do kill "$p" 2>/dev/null; done; rm -f "$M2M3/run/processor.pid" "$M2M3/run/mint.pid"; }
cashu() { "$ARK_CASHU" "$RUN_DIR/wallets/alice-ecash" "$MINT" "$@" 2>>"$RUN_DIR/ark-cashu.stderr"; }
mint_liab() { sqlite3 "$(ls "$RUN_DIR"/mint/*.sqlite | head -1)" "select coalesce(sum(total_issued) - sum(total_redeemed), 0) from keyset_amounts;"; }
jq1() { python3 -c "import json,sys; d=json.loads(sys.stdin.read().strip().splitlines()[-1]); print($1)"; }
