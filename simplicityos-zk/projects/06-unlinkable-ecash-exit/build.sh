#!/usr/bin/env bash
# 06 unlinkable ecash exit: constraint counts only (no proving; design (i) is millions of constraints).
#   nix develop ~/simplicityos-zk -c bash build.sh            design (ii) skeleton
#   nix develop ~/simplicityos-zk -c bash build.sh --ec       + secp256k1 component costs for design (i)
# --ec needs third_party/circom-ecdsa (git clone --depth 1 https://github.com/0xPARC/circom-ecdsa)
# with node_modules -> toolchain/node_modules (circomlib).
set -euo pipefail
cd "$(dirname "$0")"
L="$ZK_ROOT/toolchain/node_modules"
B=build; mkdir -p $B
count() { echo "== $1"; /usr/bin/time -p circom circuits/$1.circom --r1cs --O2 -l "$L" -l circuits -o $B/ >/dev/null
          snarkjs r1cs info $B/$1.r1cs | grep -E "Constraints|Private Inputs|Public Inputs|Outputs"; }
count note_exit
if [[ "${1:-}" == "--ec" ]]; then
  [[ -d third_party/circom-ecdsa ]] || git clone --depth 1 https://github.com/0xPARC/circom-ecdsa third_party/circom-ecdsa
  [[ -e third_party/circom-ecdsa/node_modules ]] || ln -sfn ../../../../toolchain/node_modules third_party/circom-ecdsa/node_modules
  count ec_fixedmul
  count ec_varmul
fi
