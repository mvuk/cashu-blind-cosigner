#!/usr/bin/env bash
# Linux fresh-key run: compile the three prod circuits in parallel, then two setup lanes in parallel
# (vtxo_reserve 2^21 | cp_reserve 2^20 then own_policy2 2^20), each under its own lock dir.
set -uo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"
mkdir -p build
for c in own_policy2 vtxo_reserve cp_reserve; do
	[ -f build/$c.r1cs ] || ./compile.sh $c prod > build/compile-$c.log 2>&1 &
done; wait
ls build/*.r1cs
ZK_HEAVY_LOCK=$ZK/.heavy.lock.a ./setup.sh vtxo_reserve 21 > build/setup-vtxo_reserve.log 2>&1 &
( ZK_HEAVY_LOCK=$ZK/.heavy.lock.b ./setup.sh cp_reserve 20 > build/setup-cp_reserve.log 2>&1
  ZK_HEAVY_LOCK=$ZK/.heavy.lock.b ./setup.sh own_policy2 20 > build/setup-own_policy2.log 2>&1 ) &
wait
cat build/SETUP.txt
