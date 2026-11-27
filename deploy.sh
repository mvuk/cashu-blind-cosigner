#!/usr/bin/env bash
# deploy.sh <setup|up|demo|down|status>: the whole regtest demo from a clean clone (x86_64 Linux or Apple silicon,
# nix with flakes). Called by the flake apps (`nix run .#setup` etc.), runnable directly. Idempotent and restartable:
# every step skips what is already built; a failed step can simply be rerun.
#   setup  fetch the pinned sources (public git), build every binary, npm ci, rapidsnark, download the ptau files,
#          bring up a FRESH route stack once to read its keys (K, A), regenerate the circuits for them, run all setups
#   up     M1's on-chain stack (19800-19820) + the Ark route stack (19900-19939)
#   demo   up, then M1, M2/M3 (real cdk-mintd) and the Ark blind melt; prints the three scores + receipt paths
#   down   stop both stacks
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ZK=$ROOT/simplicityos-zk CS=$ROOT/cashu-simplicityos INT=$ROOT/simplicityos-zk/integration
IM=$ZK/integration-mint ROUTE=$ZK/integration-mint/ark/route ARK=$ZK/integration-mint/ark
ST=$ROOT/.deploy; mkdir -p "$ST"
LOG=$ST/logs; mkdir -p "$LOG"
export CARGO_INCREMENTAL=0 CARGO_NET_GIT_FETCH_WITH_CLI=true ZK_CARGO_OFFLINE=
# pins (cashu-simplicityos/scripts/setup.sh pins the shepherd hub and cdk; shepherd-bark is plugins.lock's fork rev)
SHEPHERD_BARK_URL=https://gitlab.com/matthewvuk/shepherd-bark.git SHEPHERD_BARK_REV=5d035cdcd035f519119e2359d6c9971ac572d4fd
PPOT=https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080
PTAU_20_SHA=560412532a1205145d5f21585274fb2cef61273496ddc7186aec855aab01a8cd
PTAU_21_SHA=b4131202088141088d83fc05d654a142b51117df0960568613069e0719e7645a

say() { printf '\033[1m[deploy %s]\033[0m %s\n' "$(date +%H:%M:%S)" "$*"; }
die() { printf '[deploy] ERROR: %s\n' "$*" >&2; exit 1; }
done_() { [[ -f $ST/$1.done ]]; }
mark() { touch "$ST/$1.done"; }
# step NAME CMD...: run once (stamp in .deploy/), log to .deploy/logs/NAME.log
step() { local n=$1; shift
	if done_ "$n"; then say "$n: done already"; return 0; fi
	say "$n ..."; local t0=$SECONDS
	if "$@" > "$LOG/$n.log" 2>&1; then mark "$n"; say "$n: ok ($((SECONDS - t0)) s)"
	else tail -25 "$LOG/$n.log"; die "$n failed (log $LOG/$n.log); rerun to resume"; fi; }
nixint() { nix develop "path:$INT/nixenv" -c "$@"; }    # Rust 1.90 (+1.98.1 at $RUST_1_98_BIN), bitcoind, postgres
nixzk() { nix develop "$ZK" -c "$@"; }                   # circom, node, cmake/gmp, bitcoind (git flake: tracked files only)
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# ------------------------------------------------------------------ setup steps
s_sources() {
	bash "$CS/scripts/setup.sh"                                        # shepherd hub @7b2ce06d (+ plugin submodules), cdk @8006cc30, overlay
	local f=$CS/.demo/shepherd/.quickstart/shepherd-bark
	mkdir -p "$(dirname "$f")"
	[[ -d $f/.git ]] || git clone -q "$SHEPHERD_BARK_URL" "$f"
	git -C "$f" -c advice.detachedHead=false checkout -q "$SHEPHERD_BARK_REV"
}
s_integration() { CS_SHEPHERD=$CS/.demo/shepherd "$INT/setup.sh"; }   # captaind, watchmand, demo-cosigner, sdemo, prunesrv
s_srun() { nixint bash -c "cd '$INT/build/shepherd/plugins/shepherd-demos/simplicity-runner' && CARGO_TARGET_DIR='$INT/build/shepherd/.quickstart/target/srun' cargo build --locked --release"; }
s_route() { "$ROUTE/setup.sh"; }                                      # the route's co-signer (+ reserve tier)
s_tools() { local t; for t in btcprune gateexec bip340verify zk-engine; do nixint bash -c "cd '$ZK/tools/$t' && cargo build --release" || return 1; done; }
s_mint() {
	nixint bash -c "cd '$CS/.demo/cdk' && PATH=\$RUST_1_98_BIN:\$PATH CARGO_TARGET_DIR='$CS/.demo/target-cdk' cargo build --release -p cdk-mintd --no-default-features --features grpc-processor,sqlite" || return 1
	nixint bash -c "cd '$CS/ark-cashu' && PATH=\$RUST_1_98_BIN:\$PATH cargo build --release"
}
s_npm() { nixzk bash -c "cd '$ZK/toolchain' && npm ci --no-audit --no-fund"; }
s_rapidsnark() { nixzk "$ZK/tools/rapidsnark/build.sh"; }
s_ptau() {
	local p sha f
	for p in 20 21; do
		f=$ZK/toolchain/ptau/ppot_0080_$p.ptau; sha=PTAU_${p}_SHA
		if [[ -f $f && $(sha256 "$f") == "${!sha}" ]]; then continue; fi
		say "  downloading ppot_0080_$p.ptau (PSE perpetual powers of tau)"
		curl -fL --retry 20 --retry-all-errors -C - -o "$f" "$PPOT/ppot_0080_$p.ptau" || return 1
		[[ $(sha256 "$f") == "${!sha}" ]] || { echo "sha256 mismatch: $f"; rm -f "$f"; return 1; }
	done
}
s_l2reserve() { nixzk bash "$ZK/level2-reserve/setup.sh"; }          # M1/M2/M3: rs.zkey (not key-pinned)
# the route stack's keys: K (co-signer root) and A (captaind); fresh on the first run, kept after
s_routekeys() {
	local run=$ROUTE/build/shepherd/.quickstart/run
	[[ -f $run/captaind/data/mnemonic ]] || { mkdir -p "$run"; touch "$run/.route-fresh"; }
	"$ROUTE/up.sh" || return 1
	cat > "$ST/getka.sh" <<'EOF'
cd "$1" && . ./env.sh >/dev/null 2>&1 || exit 1
. "$IINT/lib/common.sh" getka >/dev/null 2>&1
K=$(python3 "$IINT/l2/keys.py" root "$COSIGNER_ROOT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["K"])')
wallet katmp >/dev/null 2>&1
A=$(sd katmp info | python3 -c 'import json,sys; print(json.loads(sys.stdin.read().strip().splitlines()[-1])["server_pubkey"])')
echo "$K $A"
EOF
	nixint bash "$ST/getka.sh" "$ROUTE" > "$ST/getka.out" 2>&1 || return 1
	grep -E '^0[23][0-9a-f]{64} 0[23]' "$ST/getka.out" | tail -1 > "$ST/keys.new"
	grep -qE '^0[23][0-9a-f]{64} 0[23][0-9a-f]{64}$' "$ST/keys.new" || { cat "$ST/keys.new"; return 1; }
	"$ROUTE/down.sh" >/dev/null 2>&1 || true
}
# regenerate the K/A tables and every circuit pinned to them (only when K/A differ from the last setup)
s_arkcircuits() {
	read -r K A < "$ST/keys.new"
	if [[ "$(cat "$ARK/build/keys.txt" 2>/dev/null)" != "$K $A" ]]; then
		nixzk python3 "$INT/l2/gen_tables.py" "$K" "$A" || return 1
		rm -rf "$ARK/build"/{own_policy2,vtxo_reserve,cp_reserve}{.r1cs,.zkey,_vk.json,_js,.sym} "$ROUTE/build/ark-reserve"
		mkdir -p "$ARK/build"; echo "$K $A" > "$ARK/build/keys.txt"
	fi
	for c in own_policy2 vtxo_reserve cp_reserve; do [[ -f $ARK/build/$c.zkey ]] || { nixzk "$ARK/build-all-linux.sh"; break; }; done
	for c in own_policy2 vtxo_reserve cp_reserve; do [[ -f $ARK/build/$c.zkey ]] || return 1; done
}

setup() {
	local t0=$SECONDS
	command -v nix >/dev/null || die "nix (with flakes) is required"
	rmdir "$ZK"/.heavy.lock "$ZK"/.heavy.lock.* 2>/dev/null   # stale locks from an interrupted run
	step sources s_sources
	step integration s_integration
	step srun s_srun
	step route s_route
	step tools s_tools
	step mint s_mint
	step npm s_npm
	step rapidsnark s_rapidsnark
	step ptau s_ptau
	step l2reserve s_l2reserve
	step routekeys s_routekeys
	rm -f "$ST/arkcircuits.done"; step arkcircuits s_arkcircuits
	say "setup complete in $(( (SECONDS - t0) / 60 )) min. Keys: $(cat "$ST/keys.new"). Next: nix run .#demo"
}

# Output goes to files, never through a pipe: a helper that `nix develop` leaves running (crashpad_handler)
# inherits stdout, and a pipe reader would then wait for it forever.
run() { local name=$1; shift; "$@" > "$LOG/$name.log" 2>&1; local rc=$?; tail -1 "$LOG/$name.log"; return $rc; }
up() {
	run up-m1 "$IM/up.sh"
	[[ -f $ROUTE/build/shepherd/.quickstart/run/captaind/data/mnemonic ]] || die "no route stack keys: run setup first"
	run up-route "$ROUTE/up.sh"
}
down() { "$IM/m2m3/down.sh" >/dev/null 2>&1; run down-m1 "$IM/down.sh"; run down-route "$ROUTE/down.sh"; }

demo() {
	[[ -f $ST/arkcircuits.done ]] || die "run setup first (nix run .#setup)"
	up
	local t0=$SECONDS out1 out2 out3 r3
	say "M1 (blind ZK Cashu reserve, on-chain dev backend)"
	"$IM/run-m1.sh" > "$LOG/demo-m1.log" 2>&1
	out1=$(grep -aE '^(PASS|FAIL) m1' "$LOG/demo-m1.log" | tail -1); echo "  $out1"
	say "M2/M3 (a real cdk-mintd in front of the blind reserve)"
	IDLE_S=5 "$IM/m2m3/go.sh" > "$LOG/demo-m2m3.log" 2>&1
	out2=$(grep -aE '^(PASS|FAIL) m2m3' "$LOG/demo-m2m3.log" | tail -1); echo "  $out2"
	say "Ark blind melt (real VTXOs, stock captaind, 4 blind co-signatures)"
	"$ROUTE/run-ark-melt.sh" > "$LOG/demo-arkmelt.log" 2>&1
	out3=$(grep -aE '^RESULT' "$LOG/demo-arkmelt.log" | tail -1); echo "  $out3"
	r3=$(ls -t "$ROUTE"/receipts/arkmelt-*.json 2>/dev/null | head -1)
	echo
	echo "== results ($(( (SECONDS - t0) / 60 )) min)"
	echo "M1      ${out1:-FAIL (see $LOG/demo-m1.log)}"
	echo "M2/M3   ${out2:-FAIL (see $LOG/demo-m2m3.log)}"
	echo "Ark     ${out3:-FAIL (see $LOG/demo-arkmelt.log)}  $r3"
	[[ $out1 == PASS* && $out2 == PASS* && $out3 == "RESULT PASS"* ]]
}

status() { ls "$ST"/*.done 2>/dev/null | xargs -n1 basename 2>/dev/null; cat "$ST/keys.new" 2>/dev/null; }

case "${1:-}" in
	setup|up|down|demo|status) "$1" ;;
	*) sed -n 2,9p "$0"; exit 2 ;;
esac
