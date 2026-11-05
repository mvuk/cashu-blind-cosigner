# Shared build steps for projects 04/07/13. Sourced by each project's build.sh.
# Needs: nix develop shell (circom, snarkjs, node, $ZK_ROOT). Writes only into $PROJ/build and $SHARED/ptau.
set -euo pipefail
SHARED="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # projects/04-anonymous-guardians
LIBS="-l $ZK_ROOT/toolchain/node_modules -l $SHARED/circuits"

ensure_tools() {
  [ -d "$SHARED/tools/node_modules/circomlibjs" ] || (cd "$SHARED/tools" && npm install circomlibjs@0.1.7)
}

compile() { # name
  mkdir -p "$PROJ/build"
  circom "$PROJ/circuits/$1.circom" --r1cs --wasm --O2 $LIBS -o "$PROJ/build/" > /dev/null
  echo "== $1"; snarkjs r1cs info "$PROJ/build/$1.r1cs" 2>&1 | grep -E "Constraints|Private Inputs|Public Inputs|Outputs" | sed 's/.*snarkJS[^:]*: /   /'
}

witness_check() { # circuit, input-prefix ; accept_* must pass, reject_* must fail
  local c=$1 pre=$2 f n
  for f in "$PROJ"/inputs/${pre}*.json; do
    n=$(basename "$f" .json); case "$n" in *.expected) continue;; esac
    if node "$PROJ/build/${c}_js/generate_witness.js" "$PROJ/build/${c}_js/${c}.wasm" "$f" "$PROJ/build/$n.wtns" > /dev/null 2>&1; then r=ok; else r=FAIL; fi
    case "$n" in *accept*) want=ok;; *) want=FAIL;; esac
    [ "$r" = "$want" ] && echo "   PASS $n (witness $r)" || { echo "   UNEXPECTED $n (witness $r)"; exit 1; }
  done
}

ptau() { # k -> $SHARED/ptau/pot<k>_final.ptau (local, toy entropy: NOT a ceremony)
  local k=$1 d="$SHARED/ptau"; mkdir -p "$d"
  [ -f "$d/pot${k}_final.ptau" ] && return
  snarkjs powersoftau new bn128 "$k" "$d/pot${k}_0.ptau" > /dev/null
  snarkjs powersoftau contribute "$d/pot${k}_0.ptau" "$d/pot${k}_1.ptau" --name=demo -e="simplicityos-zk demo" > /dev/null
  snarkjs powersoftau prepare phase2 "$d/pot${k}_1.ptau" "$d/pot${k}_final.ptau" > /dev/null
  rm -f "$d/pot${k}_0.ptau" "$d/pot${k}_1.ptau"
}

prove() { # circuit, k, accept-input-name, tamper-index-of-public (vh_hi position in public.json)
  local c=$1 k=$2 in=$3 b="$PROJ/build"
  ptau "$k"
  snarkjs groth16 setup "$b/$c.r1cs" "$SHARED/ptau/pot${k}_final.ptau" "$b/${c}_0.zkey" > /dev/null
  snarkjs zkey contribute "$b/${c}_0.zkey" "$b/$c.zkey" --name=demo -e="demo" > /dev/null
  snarkjs zkey export verificationkey "$b/$c.zkey" "$b/${c}_vk.json" > /dev/null
  local t0=$(python3 -c 'import time;print(time.time())')
  snarkjs groth16 prove "$b/$c.zkey" "$b/$in.wtns" "$b/${c}_proof.json" "$b/${c}_public.json"
  local t1=$(python3 -c 'import time;print(time.time())')
  echo "   prove $c: $(python3 -c "print(round($t1-$t0,2))") s (snarkjs CLI, wall, incl. node startup)"
  snarkjs groth16 verify "$b/${c}_vk.json" "$b/${c}_public.json" "$b/${c}_proof.json" | sed 's/.*snarkJS[^:]*: /   verify: /'
  # replay on another view: change the vh_hi public input
  python3 - "$b/${c}_public.json" "$b/${c}_public_tampered.json" "$4" <<'PY'
import json,sys; p=json.load(open(sys.argv[1])); i=int(sys.argv[3]); p[i]=str(int(p[i])^1); json.dump(p,open(sys.argv[2],"w"))
PY
  if snarkjs groth16 verify "$b/${c}_vk.json" "$b/${c}_public_tampered.json" "$b/${c}_proof.json" > /dev/null 2>&1; then echo "   UNEXPECTED: tampered vh verified"; exit 1; else echo "   PASS reject_replay_other_vh (verify false)"; fi
}
