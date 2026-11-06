#!/usr/bin/env bash
# Nested level 2: compile + Groth16 setup on the PSE perpetual powers of tau (2^20), DEV phase 2 (one contributor).
# Takes ~/simplicityos-zk/.heavy.lock around the setup (shared machine).
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd ../.. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=20000
mkdir -p build
[ -f build/nested_policy.r1cs ] || circom circuit/nested_policy.circom --r1cs --wasm --O2 -l "$ZK_ROOT/toolchain/node_modules" -o build
until mkdir "$ZK_ROOT/.heavy.lock" 2>/dev/null; do sleep 20; done
trap 'rmdir "$ZK_ROOT/.heavy.lock"' EXIT
snarkjs groth16 setup build/nested_policy.r1cs "$ZK_ROOT/toolchain/ptau/ppot_0080_20.ptau" build/np_0.zkey
snarkjs zkey contribute build/np_0.zkey build/np.zkey --name=dev -e="simplicityos-zk level2 nested dev entropy"
snarkjs zkey export verificationkey build/np.zkey build/np_vk.json
rm -f build/np_0.zkey
