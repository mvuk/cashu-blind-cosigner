#!/usr/bin/env bash
# Level 1 with change: prove a spend with the change circuit, generate its verifier (the change VK, with the
# policy commitment C pinned), its witness, and prune against the spend's 2-output transaction; run in the engine.
#   prove.sh <spend>            (PROVER=snarkjs prove.sh <spend> for the JS prover; rapidsnark is the default)
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd ../.. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
S=$1; SG="$ZK_ROOT/vendor/simple-groth16"
node build/change_policy_js/generate_witness.js build/change_policy_js/change_policy.wasm build/$S.input.json build/$S.wtns
until mkdir "$ZK_ROOT/.heavy.lock" 2>/dev/null; do sleep 10; done      # > 100k constraints: shared-machine lock
trap 'rmdir "$ZK_ROOT/.heavy.lock" 2>/dev/null || true' EXIT
if [ "${PROVER:-rapidsnark}" = rapidsnark ]; then
  /usr/bin/time -p "$ZK_ROOT/tools/rapidsnark/bin/prover" build/cp.zkey build/$S.wtns build/$S.proof.json build/$S.public.json 2>&1 | grep real
  python3 -c "import json,sys;p=sys.argv[1];json.dump({**json.load(open(p)),'curve':'bn128'},open(p,'w'))" build/$S.proof.json  # snarkjs's "curve" field
else
  /usr/bin/time -p snarkjs groth16 prove build/cp.zkey build/$S.wtns build/$S.proof.json build/$S.public.json 2>&1 | grep real
fi
rmdir "$ZK_ROOT/.heavy.lock"; trap - EXIT
snarkjs groth16 verify build/cp_vk.json build/$S.public.json build/$S.proof.json | grep -o "OK!"
C=$(python3 -c "import json;print(json.load(open('build/$S.policy.json'))['commitment_C'])")
export GROTH_BINDING_JET=outputs_hash GROTH_PIN_SIBLINGS=$C
[ -f build/prog_${C:0:16}.simpl ] || python3 "$SG/tools/groth16_snarkjs.py" program build/cp_vk.json --values 1 --out build/prog_${C:0:16}
python3 "$SG/tools/groth16_snarkjs.py" witness build/cp_vk.json build/$S.proof.json build/$S.public.json --leaves build/$S.leaves.json --out build/$S
"$ZK_ROOT/tools/btcprune/target/release/btcprune" build/prog_${C:0:16}.simpl build/$S.w0.json build/$S.tx.json build/$S | tail -1 > build/$S.prune.json
CMR=$(python3 -c "import json;print(json.load(open('build/$S.prune.json'))['bitcoin_cmr'])")
"$ZK_ROOT/tools/gateexec/target/release/gateexec" build/$S "$CMR" build/$S.tx.json 60000 | tail -1 > build/$S.engine.json
cat build/$S.prune.json build/$S.engine.json
