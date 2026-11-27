#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"
until mkdir "$ZK/.heavy.lock" 2>/dev/null; do sleep 20; done
trap 'rmdir "$ZK/.heavy.lock"' EXIT
mkdir -p dev/build
time circom dev/circuit/ark_policy.circom --r1cs --wasm --O2 -l "$ZK/toolchain/node_modules" \
	-l dev/circuit -l "$ZK/level2-blind/circuit" -l "$ZK/vendor/circom-ecdsa/circuits" -o dev/build
