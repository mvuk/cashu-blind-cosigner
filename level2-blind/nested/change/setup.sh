#!/usr/bin/env bash
# Nested level 2 with change: compile + Groth16 setup on the PSE perpetual powers of tau (2^20), phase 2 by a
# fixed beacon (`zkey beacon`, as tests/reproduce.sh does), so the zkey and VK rebuild bit for bit. A dev setup:
# production needs a ceremony. Takes ~/simplicityos-zk/.heavy.lock (shared machine) for compile and setup.
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd ../../.. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=20000
BEACON=$(printf '%s' 'simplicityos-zk level2 nested change beacon v1' | shasum -a 256 | cut -d' ' -f1)
mkdir -p build
until mkdir "$ZK_ROOT/.heavy.lock" 2>/dev/null; do sleep 15; done
trap 'rmdir "$ZK_ROOT/.heavy.lock"' EXIT
[ -f build/nested_change.r1cs ] || circom circuit/nested_change.circom --r1cs --wasm --O2 -l "$ZK_ROOT/toolchain/node_modules" -o build
snarkjs r1cs info build/nested_change.r1cs
[ "${COMPILE_ONLY:-0}" = 1 ] && exit 0
snarkjs groth16 setup build/nested_change.r1cs "$ZK_ROOT/toolchain/ptau/ppot_0080_20.ptau" build/nc_0.zkey
snarkjs zkey beacon build/nc_0.zkey build/nc.zkey "$BEACON" 10 -n=dev-beacon
snarkjs zkey export verificationkey build/nc.zkey build/nc_vk.json
rm -f build/nc_0.zkey
