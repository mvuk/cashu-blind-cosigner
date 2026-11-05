#!/usr/bin/env bash
# Level 2: Groth16 setup on the PSE perpetual powers of tau (2^20), with a DEV phase 2 (one contributor).
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd .. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=20000
snarkjs groth16 setup build/blind_policy.r1cs "$ZK_ROOT/toolchain/ptau/ppot_0080_20.ptau" build/bp_0.zkey
snarkjs zkey contribute build/bp_0.zkey build/bp.zkey --name=dev -e="simplicityos-zk level2 dev entropy"
snarkjs zkey export verificationkey build/bp.zkey build/bp_vk.json
rm -f build/bp_0.zkey
