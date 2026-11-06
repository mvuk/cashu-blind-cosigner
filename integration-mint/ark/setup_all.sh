#!/usr/bin/env bash
# Waits for ppot_0080_21.ptau (fetch21.sh assembles it), then: vtxo_reserve (2^21) first, cp_reserve and own_policy2 (2^20).
set -uo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"
until [ "$(stat -f %z "$ZK/toolchain/ptau/ppot_0080_21.ptau" 2>/dev/null || echo 0)" = 2416012434 ] && ! pgrep -f fetch21.sh >/dev/null; do sleep 20; done
while pgrep -f "circom circuit/.* -o build" >/dev/null; do sleep 5; done   # a prod compile still writing
./setup.sh vtxo_reserve 21
./setup.sh cp_reserve 20
./setup.sh own_policy2 20
