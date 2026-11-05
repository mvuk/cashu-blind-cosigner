#!/usr/bin/env bash
# 08 blind co-signing: constraint counts only (research; no proving).
#   nix develop ~/simplicityos-zk -c bash build.sh          SHA-256 half (sighash + policy + BIP340 challenge)
#   nix develop ~/simplicityos-zk -c bash build.sh --ec     + secp256k1 fixed/variable-base mult (circom-ecdsa)
set -euo pipefail
cd "$(dirname "$0")"
L="$ZK_ROOT/toolchain/node_modules"
B=build; mkdir -p $B
python3 tools/gen_tags.py
count() { echo "== $1"; /usr/bin/time -p circom circuits/$1.circom --r1cs --O2 -l "$L" -l circuits -o $B/ >/dev/null
          snarkjs r1cs info $B/$1.r1cs | grep -E "Constraints|Private Inputs|Public Inputs|Outputs"; }
count blind_challenge
if [[ "${1:-}" == "--ec" ]]; then
  # same EC components as project 06 (measured there; this reuses its clone, read-only)
  E=../06-unlinkable-ecash-exit
  echo "EC component counts: see $E/README.md (bash $E/build.sh --ec)"
fi
