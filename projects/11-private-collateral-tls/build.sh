#!/usr/bin/env bash
# 11-private-collateral-tls: compile, count, run demo vectors (witness), optional Groth16 prove.
# Run from anywhere:  cd ~/simplicityos-zk && nix develop -c projects/11-private-collateral-tls/build.sh [prove]
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); cd "$P"; ZK_ROOT=${ZK_ROOT:-$HOME/simplicityos-zk}
L="-l $ZK_ROOT/toolchain/node_modules -l $HOME/simple-groth16/circuits -l circuits"
mkdir -p build
for c in collateral_core_main collateral_bound_main nullifier_main; do
  /usr/bin/time -p circom circuits/$c.circom --r1cs --wasm --O2 $L -o build/ >/dev/null
  echo "== $c"; snarkjs r1cs info build/$c.r1cs | grep -E "Constraints|Private Inputs|Public Inputs|Outputs"
done
# vectors: C_T from the helper circuit, then accept / reject witnesses against the core circuit
python3 vectors/gen.py nf build/terms.json
snarkjs wtns calculate build/nullifier_main_js/nullifier_main.wasm build/terms.json build/commit.wtns
snarkjs wtns export json build/commit.wtns build/commit.wtns.json
CT=$(python3 -c "import json;print(json.load(open('build/commit.wtns.json'))[1])")
python3 vectors/gen.py "$CT" vectors
for v in accept reject_below reject_forged reject_nullifier; do
  if snarkjs wtns calculate build/collateral_core_main_js/collateral_core_main.wasm vectors/$v.json build/$v.wtns >/dev/null 2>&1
  then echo "$v: witness OK"; else echo "$v: witness REJECTED"; fi
done
if [ "${1:-}" = prove ]; then   # core only: needs 2^k >= constraints
  K=${K:-16}
  [ -f build/pot$K.ptau ] || { snarkjs powersoftau new bn128 $K build/pot0.ptau >/dev/null
    snarkjs powersoftau contribute build/pot0.ptau build/pot1.ptau -e=x >/dev/null
    snarkjs powersoftau prepare phase2 build/pot1.ptau build/pot$K.ptau >/dev/null; }
  snarkjs groth16 setup build/collateral_core_main.r1cs build/pot$K.ptau build/k.zkey >/dev/null
  snarkjs zkey export verificationkey build/k.zkey build/vk.json >/dev/null
  /usr/bin/time -p snarkjs groth16 prove build/k.zkey build/accept.wtns build/proof.json build/public.json
  snarkjs groth16 verify build/vk.json build/public.json build/proof.json
fi
if [ "${1:-}" = measure ]; then   # third-party cost (zk-email): RSA-2048 and a 1024-byte header SHA
  [ -d third_party/zk-email-verify ] || git clone --depth 1 https://github.com/zkemail/zk-email-verify.git third_party/zk-email-verify
  for c in rsa2048_main sha1024_main; do
    circom circuits/measure/$c.circom --r1cs --O2 -l $ZK_ROOT/toolchain/node_modules -l third_party/zk-email-verify/packages/circuits -o build/ >/dev/null
    echo "== $c"; snarkjs r1cs info build/$c.r1cs | grep Constraints
  done
fi
