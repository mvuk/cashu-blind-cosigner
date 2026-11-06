#!/usr/bin/env bash
# integration/l2/setup.sh: compile circuit/ark_policy.circom and run its Groth16 setup (PSE ppot 2^20, DEV
# phase 2, one contributor) under ~/simplicityos-zk/.heavy.lock. The circuit pins the co-signer root key K and
# the regtest Ark server key A (gen_tables.py), so it is specific to this integration stack.
set -euo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"; PATH="$ZK/toolchain/node_modules/.bin:$PATH"
export NODE_OPTIONS=--max-old-space-size=20000
mkdir -p build
until mkdir "$ZK/.heavy.lock" 2>/dev/null; do sleep 20; done
trap 'rmdir "$ZK/.heavy.lock"' EXIT
[ -f build/ark_policy.r1cs ] || time circom circuit/ark_policy.circom --r1cs --wasm --O2 -l "$ZK/toolchain/node_modules" \
	-l circuit -l "$ZK/level2-blind/circuit" -l "$ZK/vendor/circom-ecdsa/circuits" -o build
snarkjs r1cs info build/ark_policy.r1cs | grep -i constraints
[ -f build/ap.zkey ] || { time snarkjs groth16 setup build/ark_policy.r1cs "$ZK/toolchain/ptau/ppot_0080_20.ptau" build/ap_0.zkey
	snarkjs zkey contribute build/ap_0.zkey build/ap.zkey --name=dev -e="simplicityos-zk integration level2 dev entropy"
	rm -f build/ap_0.zkey; }
snarkjs zkey export verificationkey build/ap.zkey build/ap_vk.json
