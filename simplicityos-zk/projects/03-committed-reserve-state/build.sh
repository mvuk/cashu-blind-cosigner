#!/usr/bin/env bash
# Compile the skeleton, print its R1CS info and (PROVE=1, the default) run a local Groth16 setup, prove
# every inputs/accept_*.json, check every inputs/reject_*.json fails at witness generation, and check a
# tampered public signal fails verification. Local, throwaway ptau: NOT a ceremony.
#   usage: ./build.sh            (from anywhere)
#          PROVE=0 ./build.sh    (compile + info only)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CIRCUIT="${CIRCUIT:-$(basename "$(ls "$HERE"/*.circom | head -1)" .circom)}"
PTAU_K="${PTAU_K:-$(cat "$HERE/PTAU_K" 2>/dev/null || echo 12)}"
ZK_ROOT_DIR="$(cd "$HERE/../.." && pwd)"
if [ -z "${IN_ZK_SHELL:-}" ]; then
  cd "$ZK_ROOT_DIR"
  exec nix develop -c env IN_ZK_SHELL=1 CIRCUIT="$CIRCUIT" PTAU_K="$PTAU_K" PROVE="${PROVE:-1}" bash "$HERE/build.sh"
fi
cd "$HERE"
mkdir -p build
t0=$(date +%s)
circom "$CIRCUIT.circom" --r1cs --wasm --O2 -l "$ZK_ROOT/toolchain/node_modules" -o build/ 2>&1 | grep -v -i warning || true
echo "compile: $(( $(date +%s) - t0 )) s"
snarkjs r1cs info "build/$CIRCUIT.r1cs"
[ "${PROVE:-1}" = 1 ] || exit 0

B=build
if [ ! -f "$B/pot_final.ptau" ]; then
  t0=$(date +%s)
  snarkjs powersoftau new bn128 "$PTAU_K" "$B/pot_0.ptau" >/dev/null
  snarkjs powersoftau contribute "$B/pot_0.ptau" "$B/pot_1.ptau" --name=local -e="local throwaway" >/dev/null
  snarkjs powersoftau prepare phase2 "$B/pot_1.ptau" "$B/pot_final.ptau" >/dev/null
  rm -f "$B/pot_0.ptau" "$B/pot_1.ptau"
  echo "ptau 2^$PTAU_K: $(( $(date +%s) - t0 )) s"
fi
t0=$(date +%s)
snarkjs groth16 setup "$B/$CIRCUIT.r1cs" "$B/pot_final.ptau" "$B/c_0.zkey" >/dev/null
snarkjs zkey contribute "$B/c_0.zkey" "$B/c.zkey" --name=local -e="local throwaway" >/dev/null
snarkjs zkey export verificationkey "$B/c.zkey" "$B/vkey.json" >/dev/null
rm -f "$B/c_0.zkey"
echo "groth16 setup: $(( $(date +%s) - t0 )) s"

ms() { python3 -c 'import time; print(int(time.time()*1000))'; }
fail=0
for f in inputs/accept_*.json; do
  n=$(basename "$f" .json)
  a=$(ms); node "$B/${CIRCUIT}_js/generate_witness.js" "$B/${CIRCUIT}_js/$CIRCUIT.wasm" "$f" "$B/$n.wtns"; b=$(ms)
  snarkjs groth16 prove "$B/c.zkey" "$B/$n.wtns" "$B/$n.proof.json" "$B/$n.public.json"; c=$(ms)
  if snarkjs groth16 verify "$B/vkey.json" "$B/$n.public.json" "$B/$n.proof.json" | grep -q OK; then
    echo "PASS $n accepted (witness $((b-a)) ms, prove $((c-b)) ms)"
  else echo "FAIL $n did not verify"; fail=1; fi
  # tamper: bump public signal 0 (an output commitment), expect rejection
  python3 - "$B/$n.public.json" "$B/$n.tampered.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1])); p[0] = str(int(p[0]) + 1); json.dump(p, open(sys.argv[2], 'w'))
PY
  if snarkjs groth16 verify "$B/vkey.json" "$B/$n.tampered.json" "$B/$n.proof.json" | grep -q OK; then
    echo "FAIL $n tampered public signal verified"; fail=1
  else echo "PASS $n with public signal 0 tampered: rejected"; fi
done
for f in inputs/reject_*.json; do
  n=$(basename "$f" .json)
  if node "$B/${CIRCUIT}_js/generate_witness.js" "$B/${CIRCUIT}_js/$CIRCUIT.wasm" "$f" "$B/$n.wtns" >/dev/null 2>&1; then
    echo "FAIL $n produced a witness"; fail=1
  else echo "PASS $n rejected (no witness: a constraint fails)"; fi
done
exit $fail
