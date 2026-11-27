#!/usr/bin/env bash
# 01 pay-for-a-proof: compile + count all circuits; prove + verify + reject cases.
#   cd ~/simplicityos-zk && nix develop -c bash projects/01-pay-for-a-proof/build.sh
# Proving the 60k-constraint tree-bound circuit needs a 2^16 ptau: put one at build/pot16.ptau
# (e.g. Hermez powersOfTau28_hez_final_16.ptau). A local single-contributor `prepare phase2` at 2^16
# ran > 10 min on this Mac under load, so it is not generated here. The input-bound variant is
# proven with a local 2^10 ptau. NOT a ceremony: toy keys, for measurement only.
set -euo pipefail
cd "$(dirname "$0")"
L="$ZK_ROOT/toolchain/node_modules"
B=build; mkdir -p $B
for c in pay_for_proof pay_for_factor pay_for_proof_input poseidon_hash; do
  circom circuits/$c.circom --r1cs --wasm --O2 -l "$L" -l circuits -o $B/ >/dev/null
  echo "== $c"; snarkjs r1cs info $B/$c.r1cs | grep -E "Constraints|Private Inputs|Public Inputs|Outputs"
done

# H = Poseidon(x) for the accept vector
X=123456789
echo "{\"x\": \"$X\"}" > $B/ph.json
node $B/poseidon_hash_js/generate_witness.js $B/poseidon_hash_js/poseidon_hash.wasm $B/ph.json $B/ph.wtns
snarkjs wej $B/ph.wtns $B/ph.wtns.json >/dev/null
H=$(python3 -c "import json;print(json.load(open('$B/ph.wtns.json'))[1])")
echo "H = Poseidon($X) = $H"
python3 tools/vectors.py "$H" "$X" R > $B/accept.json
python3 tools/vectors.py "$H" "$X" EVIL > $B/redirect.json          # same x, payout to EVIL -> different vh
python3 tools/vectors.py "$H" "$((X+1))" R > $B/wrongx.json          # wrong preimage
strip() { python3 -c "import json,sys;d=json.load(open(sys.argv[1]));json.dump({k:v for k,v in d.items() if not k.startswith('_')},open(sys.argv[2],'w'))" "$1" "$2"; }
strip $B/accept.json $B/accept.in.json; strip $B/wrongx.json $B/wrongx.in.json
j() { python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$@"; }

# full tree-bound circuit: witness checks always; proving only with a supplied 2^16 ptau
W=$B/pay_for_proof_js
node $W/generate_witness.js $W/pay_for_proof.wasm $B/accept.in.json $B/accept.wtns
snarkjs wej $B/accept.wtns $B/accept.wtns.json >/dev/null
echo "tree root (witness): $(python3 -c "import json;print(json.load(open('$B/accept.wtns.json'))[1])")"
echo "tree root (python) : $(j $B/accept.json _expected_root)"
echo "== reject: wrong preimage (witness generation must fail)"
if node $W/generate_witness.js $W/pay_for_proof.wasm $B/wrongx.in.json $B/wrongx.wtns 2>/dev/null; then echo "UNEXPECTED: witness built"; else echo "refused (assert failed)"; fi
if [[ -f $B/pot16.ptau ]]; then
  snarkjs groth16 setup $B/pay_for_proof.r1cs $B/pot16.ptau $B/pfp.zkey >/dev/null
  snarkjs zkey export verificationkey $B/pfp.zkey $B/pfp_vk.json >/dev/null
  echo "== prove (tree-bound)"; /usr/bin/time -p snarkjs groth16 prove $B/pfp.zkey $B/accept.wtns $B/pfp_proof.json $B/pfp_public.json
  snarkjs groth16 verify $B/pfp_vk.json $B/pfp_public.json $B/pfp_proof.json
  echo "[\"$(j $B/redirect.json _expected_root)\"]" > $B/pfp_public_evil.json
  echo "== reject: redirect"; snarkjs groth16 verify $B/pfp_vk.json $B/pfp_public_evil.json $B/pfp_proof.json || true
else
  echo "(no build/pot16.ptau: tree-bound circuit not proven)"
fi

# input-bound variant: local 2^10 ptau, setup, prove, verify, reject cases
PT=$B/pot10_final.ptau
if [[ ! -f $PT ]]; then
  snarkjs powersoftau new bn128 10 $B/pot10_0.ptau >/dev/null
  snarkjs powersoftau contribute $B/pot10_0.ptau $B/pot10_1.ptau --name=local -e="local toy entropy" >/dev/null
  snarkjs powersoftau prepare phase2 $B/pot10_1.ptau $PT >/dev/null
fi
snarkjs groth16 setup $B/pay_for_proof_input.r1cs $PT $B/pin.zkey >/dev/null
snarkjs zkey export verificationkey $B/pin.zkey $B/pin_vk.json >/dev/null
echo "{\"x\": \"$X\", \"vhm\": \"$(j $B/accept.json _vhm)\", \"H\": \"$H\"}" > $B/pin_accept.json
WI=$B/pay_for_proof_input_js
node $WI/generate_witness.js $WI/pay_for_proof_input.wasm $B/pin_accept.json $B/pin.wtns
echo "== prove (input-bound)"; /usr/bin/time -p snarkjs groth16 prove $B/pin.zkey $B/pin.wtns $B/pin_proof.json $B/pin_public.json
echo "== verify accept"; snarkjs groth16 verify $B/pin_vk.json $B/pin_public.json $B/pin_proof.json
echo "[\"$(j $B/redirect.json _vhm)\", \"$H\"]" > $B/pin_public_evil.json
echo "== reject: redirect (same proof, EVIL's vh)"; snarkjs groth16 verify $B/pin_vk.json $B/pin_public_evil.json $B/pin_proof.json || true
python3 - "$B" <<'EOF'
import json, sys
b = sys.argv[1]; p = json.load(open(f"{b}/pin_proof.json"))
p["pi_a"][0] = str((int(p["pi_a"][0]) + 1))   # tamper: point no longer on curve / wrong
json.dump(p, open(f"{b}/pin_proof_bad.json", "w"))
pub = json.load(open(f"{b}/pin_public.json")); pub[1] = str(int(pub[1]) + 1)
json.dump(pub, open(f"{b}/pin_public_otherH.json", "w"))
EOF
echo "== reject: tampered proof"; snarkjs groth16 verify $B/pin_vk.json $B/pin_public.json $B/pin_proof_bad.json || true
echo "== reject: other bounty H'"; snarkjs groth16 verify $B/pin_vk.json $B/pin_public_otherH.json $B/pin_proof.json || true
