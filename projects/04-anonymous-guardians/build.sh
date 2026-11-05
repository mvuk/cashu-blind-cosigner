#!/usr/bin/env bash
# 04 anonymous guardians. Run from anywhere:  cd ~/simplicityos-zk && nix develop -c projects/04-anonymous-guardians/build.sh
# PROVE=1 also runs a local (toy) ptau 2^15, Groth16 setup, one timed prove + verify.
PROJ="$(cd "$(dirname "$0")" && pwd)"
source "$PROJ/tools/common.sh"
ensure_tools
compile anon_guardians
compile guardian_single
node "$PROJ/inputs/gen_inputs.js"
witness_check anon_guardians A_
witness_check guardian_single B_
if [ "${PROVE:-0}" = 1 ]; then
  # public.json order: outputs first (nf[3]), then vh_hi, vh_lo, root, epoch -> vh_hi at index 3
  prove anon_guardians 15 A_accept_3_of_20 3
  prove guardian_single 12 B_accept_guardian7 1
fi
