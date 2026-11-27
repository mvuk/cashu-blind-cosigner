#!/usr/bin/env bash
# Level 1: Groth16 setup on the PSE perpetual powers of tau (2^18), with a DEV phase 2 (one contributor).
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd .. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=16000
snarkjs groth16 setup build/universal_policy.r1cs "$ZK_ROOT/toolchain/ptau/ppot_0080_18.ptau" build/up_0.zkey
snarkjs zkey contribute build/up_0.zkey build/up.zkey --name=dev -e="simplicityos-zk level1 dev entropy"
snarkjs zkey export verificationkey build/up.zkey build/verification_key.json
