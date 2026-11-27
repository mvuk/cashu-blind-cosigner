#!/usr/bin/env bash
# Level 0 circuit: compile, local powers of tau (dev only, NOT a real ceremony), Groth16 setup.
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd .. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
mkdir -p build
circom circuit/multiplier.circom --r1cs --wasm --O2 -l "$ZK_ROOT/toolchain/node_modules" -o build/
snarkjs r1cs info build/multiplier.r1cs
if [ ! -f build/pot_final.ptau ]; then
  snarkjs powersoftau new bn128 16 build/pot_0.ptau
  snarkjs powersoftau contribute build/pot_0.ptau build/pot_1.ptau --name=dev -e="simplicityos-zk level0 dev entropy"
  snarkjs powersoftau prepare phase2 build/pot_1.ptau build/pot_final.ptau
fi
snarkjs groth16 setup build/multiplier.r1cs build/pot_final.ptau build/mult_0.zkey
snarkjs zkey contribute build/mult_0.zkey build/mult.zkey --name=dev -e="simplicityos-zk level0 zkey entropy"
snarkjs zkey export verificationkey build/mult.zkey build/verification_key.json
