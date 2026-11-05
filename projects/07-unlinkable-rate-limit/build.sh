#!/usr/bin/env bash
# 07 unlinkable rate limit.  cd ~/simplicityos-zk && nix develop -c projects/07-unlinkable-rate-limit/build.sh
# PROVE=1: toy local ptau (shared in 04/ptau), Groth16 setup, one timed prove + verify per design.
PROJ="$(cd "$(dirname "$0")" && pwd)"
source "$PROJ/../04-anonymous-guardians/tools/common.sh"
ensure_tools
compile rl_slots
compile rl_chain
node "$PROJ/inputs/gen_inputs.js"
witness_check rl_slots S_
witness_check rl_chain C_
if [ "${PROVE:-0}" = 1 ]; then
  # public.json: outputs first. rl_slots: nf, vh_hi.. -> 1 ; rl_chain: nf, newNote, vh_hi.. -> 2
  prove rl_slots 12 S_accept_slot3_50k 1
  prove rl_chain 15 C_accept_second_spend_300k 2
fi
