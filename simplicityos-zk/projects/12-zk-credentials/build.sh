#!/usr/bin/env bash
# 12-zk-credentials: compile, count, run demo vectors (witness), optional Groth16 prove of the core.
#   cd ~/simplicityos-zk && nix develop -c projects/12-zk-credentials/build.sh [prove]
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); cd "$P"; ZK_ROOT=${ZK_ROOT:-$HOME/simplicityos-zk}
L="-l $ZK_ROOT/toolchain/node_modules -l $HOME/simple-groth16/circuits -l circuits"
mkdir -p build
for c in credential_core_main credential_bound_main; do
  /usr/bin/time -p circom circuits/$c.circom --r1cs --wasm --O2 $L -o build/ >/dev/null
  echo "== $c"; snarkjs r1cs info build/$c.r1cs | grep -E "Constraints|Private Inputs|Public Inputs|Outputs"
done
[ -d third_party/node_modules/circomlibjs ] || (cd third_party && echo '{"private":true}' > package.json && npm install --silent circomlibjs@0.1.7)
node vectors/gen.mjs vectors
for v in accept reject_minor reject_jurisdiction reject_revoked reject_reused_nullifier_swap; do
  if snarkjs wtns calculate build/credential_core_main_js/credential_core_main.wasm vectors/$v.json build/$v.wtns >/dev/null 2>&1
  then echo "$v: witness OK"; else echo "$v: witness REJECTED"; fi
done
if [ "${1:-}" = prove ]; then
  K=${K:-16}; PT=${PTAU:-$ZK_ROOT/projects/11-private-collateral-tls/build/pot$K.ptau}
  [ -f "$PT" ] || { PT=build/pot$K.ptau; snarkjs powersoftau new bn128 $K build/pot0.ptau >/dev/null
    snarkjs powersoftau contribute build/pot0.ptau build/pot1.ptau -e=x >/dev/null
    snarkjs powersoftau prepare phase2 build/pot1.ptau $PT >/dev/null; }
  snarkjs groth16 setup build/credential_core_main.r1cs $PT build/k.zkey >/dev/null
  snarkjs zkey export verificationkey build/k.zkey build/vk.json >/dev/null
  /usr/bin/time -p snarkjs groth16 prove build/k.zkey build/accept.wtns build/proof.json build/public.json
  snarkjs groth16 verify build/vk.json build/public.json build/proof.json
fi
