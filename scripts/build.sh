#!/usr/bin/env bash
# scripts/build.sh: build everything from source (inside `nix develop`).
# captaind/watchmand and the wallet driver use Rust 1.90; the co-signer,
# cdk-mintd and ark-cashu use 1.98.1 ($RUST_1_98_BIN). First run: ~25 min.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
Q=$ROOT/.demo/shepherd/.quickstart; D=$ROOT/.demo/shepherd/plugins/shepherd-demos
export CARGO_NET_GIT_FETCH_WITH_CLI=true
b() { echo "== $1"; shift; "$@" 2>&1 | grep -E "^error|Finished" | tail -3; }
# captaind + watchmand: the quickstart clones the bark fork at its locked rev
(cd "$ROOT/.demo/shepherd" && QS_SKIP_BUILD=1 bash -c '. quickstart/common.sh; mkdir -p "$QS_WS"; [[ -d "$QS_FORK/.git" ]] || git clone -q https://gitlab.com/matthewvuk/shepherd-bark.git "$QS_FORK"; git -C "$QS_FORK" checkout -q 5d035cdcd035f519119e2359d6c9971ac572d4fd')
b "captaind + watchmand" bash -c "cd $Q/shepherd-bark && CARGO_TARGET_DIR=$Q/target/bark cargo build --locked --bin captaind --bin watchmand"
b "co-signer (1.98.1)" bash -c "cd $D/harness/cosigner && PATH=$RUST_1_98_BIN:\$PATH CARGO_TARGET_DIR=$Q/target/demos cargo build --locked --release"
b "wallet driver (sdemo)" bash -c "cd $D/harness/driver && CARGO_TARGET_DIR=$Q/target/demos cargo build --locked"
b "simplicity-runner" bash -c "cd $D/simplicity-runner && CARGO_TARGET_DIR=$Q/target/srun cargo build --locked --release"
b "cdk-mintd (1.98.1)" bash -c "cd $ROOT/.demo/cdk && PATH=$RUST_1_98_BIN:\$PATH CARGO_TARGET_DIR=$ROOT/.demo/target-cdk cargo build --release -p cdk-mintd --no-default-features --features grpc-processor,sqlite"
b "ark-cashu (1.98.1)" bash -c "cd $ROOT/ark-cashu && PATH=$RUST_1_98_BIN:\$PATH cargo build --release"
