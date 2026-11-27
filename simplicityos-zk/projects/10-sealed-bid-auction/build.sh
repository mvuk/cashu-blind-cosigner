#!/usr/bin/env bash
# 10-sealed-bid-auction: compile, count, run demo vectors (witness), optional Groth16 prove.
# Run from anywhere:  cd ~/simplicityos-zk && nix develop -c projects/10-sealed-bid-auction/build.sh [prove]
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); cd "$P"; ZK_ROOT=${ZK_ROOT:-$HOME/simplicityos-zk}
L="-l $ZK_ROOT/toolchain/node_modules -l $HOME/simple-groth16/circuits -l circuits"
mkdir -p build
for c in auction_core_main auction_bound_main board_main; do
  /usr/bin/time -p circom circuits/$c.circom --r1cs --wasm --O2 $L -o build/ >/dev/null
  echo "== $c"; snarkjs r1cs info build/$c.r1cs | grep -E "Constraints|Private Inputs|Public Inputs|Outputs"
done
# vectors: C_T from the helper circuit, then accept / reject witnesses against the core circuit
python3 vectors/gen.py board build/terms.json
snarkjs wtns calculate build/board_main_js/board_main.wasm build/terms.json build/commit.wtns
snarkjs wtns export json build/commit.wtns build/commit.wtns.json
CT=$(python3 -c "import json;print(json.load(open('build/commit.wtns.json'))[1])")
python3 vectors/gen.py "$CT" vectors
for v in accept reject_not_max reject_underpay reject_redirect reject_board; do
  if snarkjs wtns calculate build/auction_core_main_js/auction_core_main.wasm vectors/$v.json build/$v.wtns >/dev/null 2>&1
  then echo "$v: witness OK"; else echo "$v: witness REJECTED"; fi
done
if [ "${1:-}" = prove ]; then   # core only: needs 2^k >= constraints
  K=${K:-16}
  [ -f build/pot$K.ptau ] || { snarkjs powersoftau new bn128 $K build/pot0.ptau >/dev/null
    snarkjs powersoftau contribute build/pot0.ptau build/pot1.ptau -e=x >/dev/null
    snarkjs powersoftau prepare phase2 build/pot1.ptau build/pot$K.ptau >/dev/null; }
  snarkjs groth16 setup build/auction_core_main.r1cs build/pot$K.ptau build/k.zkey >/dev/null
  snarkjs zkey export verificationkey build/k.zkey build/vk.json >/dev/null
  /usr/bin/time -p snarkjs groth16 prove build/k.zkey build/accept.wtns build/proof.json build/public.json
  snarkjs groth16 verify build/vk.json build/public.json build/proof.json
fi
