#!/usr/bin/env bash
# Level 1: prove an app's spend with the universal circuit, generate its verifier (the SAME verifying key,
# with the app's policy commitment C pinned), its witness, and prune against the app's transaction.
#   prove.sh <app>            (PROVER=rapidsnark prove.sh <app> for the native prover)
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd .. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
APP=$1; SG="$ZK_ROOT/vendor/simple-groth16"
node build/universal_policy_js/generate_witness.js build/universal_policy_js/universal_policy.wasm build/$APP.input.json build/$APP.wtns
if [ "${PROVER:-snarkjs}" = rapidsnark ]; then   # opt-in: tools/rapidsnark/build.sh; same zkey, same proof JSON
  /usr/bin/time -p "$ZK_ROOT/tools/rapidsnark/bin/prover" build/up.zkey build/$APP.wtns build/$APP.proof.json build/$APP.public.json 2>&1 | grep real
  python3 -c "import json,sys;p=sys.argv[1];json.dump({**json.load(open(p)),'curve':'bn128'},open(p,'w'))" build/$APP.proof.json  # snarkjs's "curve" field
else
  /usr/bin/time -p snarkjs groth16 prove build/up.zkey build/$APP.wtns build/$APP.proof.json build/$APP.public.json 2>&1 | grep real
fi
snarkjs groth16 verify build/verification_key.json build/$APP.public.json build/$APP.proof.json | grep -o "OK!"
C=$(python3 -c "import json;print(json.load(open('build/$APP.policy.json'))['commitment_C'])")
export GROTH_BINDING_JET=outputs_hash GROTH_PIN_SIBLINGS=$C
python3 "$SG/tools/groth16_snarkjs.py" program build/verification_key.json --values 1 --out build/$APP
python3 "$SG/tools/groth16_snarkjs.py" witness build/verification_key.json build/$APP.proof.json build/$APP.public.json --leaves build/$APP.leaves.json --out build/$APP
"$ZK_ROOT/tools/btcprune/target/release/btcprune" build/$APP.simpl build/$APP.w0.json build/$APP.tx.json build/$APP | tail -1 > build/$APP.prune.json
cat build/$APP.prune.json
