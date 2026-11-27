#!/usr/bin/env bash
# Level 0: prove a*b=c bound to the 'pay' transaction's outputs_hash, generate the Bitcoin-bound verifier
# and its witness, then prune it against the transaction.
set -euo pipefail
cd "$(dirname "$0")"; ZK_ROOT="$(cd .. && pwd)"; PATH="$ZK_ROOT/toolchain/node_modules/.bin:$PATH"
SG="$ZK_ROOT/vendor/simple-groth16"
TX=${TX:-pay}
python3 gate_tx.py pay >/dev/null; python3 gate_tx.py redirect >/dev/null
python3 - <<PY
import json
h = json.load(open('build/pay.tx.json'))['outputs_hash']
v = int(h, 16)
# high-entropy private factors (fixed, so the run is reproducible), c = a*b mod r
import hashlib
r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
a = int.from_bytes(hashlib.sha256(b'simplicityos-zk level0 a').digest(), 'big') % r
b = int.from_bytes(hashlib.sha256(b'simplicityos-zk level0 b').digest(), 'big') % r
c = a * b % r
json.dump({'a': str(a), 'b': str(b), 'c': str(c), 'sighash': [str(v >> 128), str(v & (2**128 - 1))]}, open('build/input.json', 'w'))
json.dump({'sighash': h, 'values': [str(c)]}, open('build/leaves.json', 'w'))
PY
node build/multiplier_js/generate_witness.js build/multiplier_js/multiplier.wasm build/input.json build/witness.wtns
time snarkjs groth16 prove build/mult.zkey build/witness.wtns build/proof.json build/public.json
snarkjs groth16 verify build/verification_key.json build/public.json build/proof.json
export GROTH_BINDING_JET=outputs_hash
[ -f build/gate.simpl ] || time python3 "$SG/tools/groth16_snarkjs.py" program build/verification_key.json --values 1 --out build/gate
time python3 "$SG/tools/groth16_snarkjs.py" witness build/verification_key.json build/proof.json build/public.json --leaves build/leaves.json --out build/gate
