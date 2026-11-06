#!/usr/bin/env bash
# Reproduce the simplicityos-zk test suite.
#
#   nix develop -c tests/reproduce.sh                 cached: check the artifact manifest, then run every test
#   nix develop -c tests/reproduce.sh --scratch [0 1 2] [--clean]
#                                                     rebuild levels from source into tests/build/scratch
#                                                     (circom, fixed-beacon Groth16 setup, prove, generate the
#                                                     verifier, prune, run in the engine, blind-sign at level 2),
#                                                     check them against tests/expected.json, then run every test
#   nix develop -c tests/reproduce.sh --record [section ...]
#                                                     write current hashes into tests/expected.json (after a
#                                                     deliberate change; sections: deterministic cached scratch)
#   ... --fast                                        skip the slow (pruner, ~3 min each) and perf tests
#
# The level-1/2 Groth16 setups and proofs take ~/simplicityos-zk/.heavy.lock (shared machine); the scratch
# rebuild of all three levels takes roughly 30 min, most of it the level-2 setup and five pruner runs.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/toolchain/node_modules/.bin:$PATH"

command -v circom >/dev/null && command -v node >/dev/null || { echo "run inside: nix develop -c tests/reproduce.sh"; exit 2; }
echo "toolchain: $(circom --version) | node $(node --version) | $(snarkjs --version 2>&1 | head -1)"
for t in gateexec btcprune bip340verify; do
  [ -x "tools/$t/target/release/$t" ] || (cd "tools/$t" && cargo build --release -q)
done

mode=cached; levels=(); fast=(); clean=(); record=()
while [ $# -gt 0 ]; do
  case "$1" in
    --scratch) mode=scratch ;;
    --record) mode=record ;;
    --fast) fast=(--fast) ;;
    --clean) clean=(--clean) ;;
    0|1|2) levels+=("$1") ;;
    deterministic|cached|scratch) record+=("$1") ;;
    *) echo "unknown argument: $1"; exit 2 ;;
  esac
  shift
done

if [ "$mode" = record ]; then
  python3 tests/zkt/manifest.py record ${record[@]+"${record[@]}"}
  exit 0
fi

if [ "$mode" = scratch ]; then
  python3 tests/zkt/scratch.py ${levels[@]+"${levels[@]}"} ${clean[@]+"${clean[@]}"}
  # the rebuilt r1cs/wasm must equal the cached ones (circom is deterministic)
  python3 - <<'PY'
import json, sys
s = json.load(open('tests/build/scratch/summary.json'))
e = json.load(open('tests/expected.json'))['deterministic']
names = {'level0': 'stage0-gate/build/multiplier', 'level1': 'level1-universal/build/universal_policy', 'level2': 'level2-blind/build/blind_policy'}
bad = 0
for lv, base in names.items():
    if lv in s:
        ok = s[lv]['r1cs_sha256'] == e['r1cs'].get(base + '.r1cs')
        bad += not ok
        print(f"{lv}: rebuilt r1cs {'==' if ok else '!='} cached r1cs")
sys.exit(1 if bad else 0)
PY
fi

echo "== manifest"
python3 tests/zkt/manifest.py check deterministic cached scratch
echo "== tests"
python3 tests/run.py ${fast[@]+"${fast[@]}"}
