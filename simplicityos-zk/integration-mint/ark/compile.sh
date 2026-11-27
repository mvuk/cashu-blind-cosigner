#!/usr/bin/env bash
# integration-mint/ark/compile.sh <circuit> [dev|prod]
#   dev : integration/l2/dev tables (dev K, A: witness tests can simulate captaind) -> ark/dev/
#   prod: integration/l2/circuit tables (the regtest co-signer root K and captaind A) -> ark/build/
set -euo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"
CIRC=$1; MODE=${2:-dev}
CIRCOM=${CIRCOM:-$(command -v circom || echo /nix/store/1k37146jq9yxphsxndj0shff3ss71ql5-circom-2.2.3/bin/circom)}
if [ "$MODE" = dev ]; then TAB="$ZK/integration/l2/dev/circuit"; OUT=dev; else TAB="$ZK/integration/l2/circuit"; OUT=build; fi
mkdir -p $OUT
time "$CIRCOM" circuit/$CIRC.circom --r1cs --wasm --O2 -l "$ZK/toolchain/node_modules" -l circuit -l "$TAB" \
	-l "$ZK/level2-blind/circuit" -l "$ZK/vendor/circom-ecdsa/circuits" -o $OUT 2>&1 | grep -v "^\s*$" | tail -12
