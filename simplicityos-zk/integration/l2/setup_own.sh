#!/usr/bin/env bash
# integration/l2/setup_own.sh: compile circuit/own_policy.circom (the blind ownership attestation) and its
# Groth16 setup (PSE ppot 2^20, DEV phase 2) under ~/simplicityos-zk/.heavy.lock.
set -euo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"; PATH="$ZK/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=20000
mkdir -p build
until mkdir "$ZK/.heavy.lock" 2>/dev/null; do sleep 20; done
trap 'rmdir "$ZK/.heavy.lock"' EXIT
[ -f build/own_policy.r1cs ] || circom circuit/own_policy.circom --r1cs --wasm --O2 -l "$ZK/toolchain/node_modules" \
	-l circuit -l "$ZK/level2-blind/circuit" -l "$ZK/vendor/circom-ecdsa/circuits" -o build
snarkjs r1cs info build/own_policy.r1cs | grep -i constraints
[ -f build/op.zkey ] || { snarkjs groth16 setup build/own_policy.r1cs "$ZK/toolchain/ptau/ppot_0080_20.ptau" build/op_0.zkey
	snarkjs zkey contribute build/op_0.zkey build/op.zkey --name=dev -e="simplicityos-zk integration level2 ownership dev entropy"
	rm -f build/op_0.zkey; }
snarkjs zkey export verificationkey build/op.zkey build/op_vk.json
