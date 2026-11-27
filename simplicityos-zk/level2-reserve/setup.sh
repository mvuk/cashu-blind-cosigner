#!/usr/bin/env bash
# The blind Cashu reserve: compile, then Groth16 setup on the PSE perpetual powers of tau (2^20; the circuit
# has 769,863 constraints), with a DEV phase 2 (one contributor), as level 2.
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd .. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=20000
mkdir -p build
[ -f build/reserve.r1cs ] || circom circuit/reserve.circom --r1cs --wasm --O2 -l "$ZK_ROOT/toolchain/node_modules" -o build
snarkjs groth16 setup build/reserve.r1cs "$ZK_ROOT/toolchain/ptau/ppot_0080_20.ptau" build/rs_0.zkey
snarkjs zkey contribute build/rs_0.zkey build/rs.zkey --name=dev -e="simplicityos-zk blind reserve dev entropy"
snarkjs zkey export verificationkey build/rs.zkey build/rs_vk.json
rm -f build/rs_0.zkey
