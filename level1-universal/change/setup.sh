#!/usr/bin/env bash
# Level 1 with change: compile + Groth16 setup on the PSE perpetual powers of tau (2^18), phase 2 by a fixed
# beacon (`zkey beacon`, as tests/reproduce.sh does), so the zkey and VK rebuild bit for bit. A dev setup:
# production needs a ceremony. Takes ~/simplicityos-zk/.heavy.lock (shared machine).
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd ../.. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=16000
BEACON=$(printf '%s' 'simplicityos-zk level1 change beacon v1' | shasum -a 256 | cut -d' ' -f1)
mkdir -p build
until mkdir "$ZK_ROOT/.heavy.lock" 2>/dev/null; do sleep 15; done
trap 'rmdir "$ZK_ROOT/.heavy.lock"' EXIT
[ -f build/change_policy.r1cs ] || circom circuit/change_policy.circom --r1cs --wasm --O2 -l "$ZK_ROOT/toolchain/node_modules" -o build
snarkjs r1cs info build/change_policy.r1cs
snarkjs groth16 setup build/change_policy.r1cs "$ZK_ROOT/toolchain/ptau/ppot_0080_18.ptau" build/cp_0.zkey
snarkjs zkey beacon build/cp_0.zkey build/cp.zkey "$BEACON" 10 -n=dev-beacon
snarkjs zkey export verificationkey build/cp.zkey build/cp_vk.json
rm -f build/cp_0.zkey
