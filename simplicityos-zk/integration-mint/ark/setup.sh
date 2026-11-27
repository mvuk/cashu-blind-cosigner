#!/usr/bin/env bash
# integration-mint/ark/setup.sh <circuit> <20|21>
# Production compile (integration/l2/circuit tables: the regtest co-signer root K and captaind A) and Groth16
# setup on the PSE perpetual powers of tau, phase 2 by a fixed beacon (`zkey beacon`), so zkey and VK rebuild bit
# for bit. A DEV setup: production needs a ceremony. Under ~/simplicityos-zk/.heavy.lock.
#   vtxo_reserve -> 21 (1,098,375 constraints > 2^20);  cp_reserve, own_policy2 -> 20
set -euo pipefail
cd "$(dirname "$0")"; ZK="$(cd ../.. && pwd)"; PATH="$ZK/toolchain/node_modules/.bin:$PATH"
CIRC=$1; POW=$2
PTAU="$ZK/toolchain/ptau/ppot_0080_$POW.ptau"
command -v shasum >/dev/null || shasum() { shift 2; sha256sum "$@"; }   # Linux without perl's shasum
export NODE_OPTIONS=--max-old-space-size=20000
BEACON=$(printf '%s' "simplicityos-zk integration-mint ark $CIRC beacon v1" | shasum -a 256 | cut -d' ' -f1)
if [ "$POW" = 21 ]; then
	[ "$(python3 "$ZK/toolchain/ptau/etag.py" "$PTAU" 8)" = aa949f0a8c16011be4c7c0cd198c3263-289 ] \
		|| { echo "ppot_0080_21.ptau missing or ETag mismatch"; exit 1; }
fi
mkdir -p build
LOCK=${ZK_HEAVY_LOCK:-$ZK/.heavy.lock}   # a separate lock per job runs setups in parallel (RAM permitting)
until mkdir "$LOCK" 2>/dev/null; do sleep 15; done
trap 'rmdir "$LOCK"' EXIT
[ -f build/$CIRC.r1cs ] || ./compile.sh $CIRC prod
snarkjs r1cs info build/$CIRC.r1cs | grep -i constraints
time snarkjs groth16 setup build/$CIRC.r1cs "$PTAU" build/${CIRC}_0.zkey
time snarkjs zkey beacon build/${CIRC}_0.zkey build/$CIRC.zkey "$BEACON" 10 -n=dev-beacon
snarkjs zkey export verificationkey build/$CIRC.zkey build/${CIRC}_vk.json
rm -f build/${CIRC}_0.zkey
echo "$CIRC vk sha256 $(shasum -a 256 build/${CIRC}_vk.json | cut -d' ' -f1) zkey sha256 $(shasum -a 256 build/$CIRC.zkey | cut -d' ' -f1)" | tee -a build/SETUP.txt
