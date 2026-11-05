#!/usr/bin/env bash
# 13 anonymous treasury vote.  cd ~/simplicityos-zk && nix develop -c projects/13-anonymous-treasury-vote/build.sh
# PROVE=1: toy local ptau 2^16 (shared in 04/ptau), Groth16 setup, one timed prove + verify.
PROJ="$(cd "$(dirname "$0")" && pwd)"
source "$PROJ/../04-anonymous-guardians/tools/common.sh"
ensure_tools
compile weighted_vote
node "$PROJ/inputs/gen_inputs.js"
witness_check weighted_vote V_
if [ "${PROVE:-0}" = 1 ]; then
  # public.json: no outputs; vh_hi at index 0
  prove weighted_vote 16 V_accept_4_voters_133_of_206 0
fi
