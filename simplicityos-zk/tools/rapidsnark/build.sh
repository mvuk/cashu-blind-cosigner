#!/usr/bin/env bash
# Build iden3/rapidsnark (Groth16 prover, C++/GMP, arm64 or x86_64 asm field arithmetic) at a pinned commit.
#   nix develop -c tools/rapidsnark/build.sh      → tools/rapidsnark/bin/prover
# Pins: rapidsnark v0.0.8 = 2921b0eb33369f4d329a6902e97959246b802e6c; submodules at the commits that tag
# records (checked below). GMP and cmake come from the flake (nixpkgs pin in flake.lock), not build_gmp.sh.
set -euo pipefail
cd "$(dirname "$0")"
REV=2921b0eb33369f4d329a6902e97959246b802e6c
SUBS="depends/circom_runtime=839785075f90a060a5ee5697c6c6e27f85aa35ee
depends/ffiasm=aa90166dc4c5a075b835a398e15cc1e06ac90e95
depends/json=350ff4f7ced7c4117eae2fb93df02823c8021fcb"
if [ ! -d src/.git ]; then
  git clone -q --depth 1 --branch v0.0.8 https://github.com/iden3/rapidsnark.git src
fi
[ "$(git -C src rev-parse HEAD)" = "$REV" ] || { echo "src is not at $REV"; exit 1; }
for e in $SUBS; do
  p=${e%%=*}; want=${e#*=}
  git -C src submodule update --init --depth 1 "$p" >/dev/null
  [ "$(git -C "src/$p" rev-parse HEAD)" = "$want" ] || { echo "$p is not at $want"; exit 1; }
done
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) PLAT=macos_arm64 ;;
  Darwin-x86_64) PLAT=macos_x86_64 ;;
  Linux-aarch64) PLAT=aarch64 ;;
  *) PLAT=x86_64 ;;
esac
rm -rf build && mkdir build && cd build
# no build_gmp.sh: the CMake falls back to the system (nix) libgmp
# -include cstdint: newer GCC no longer pulls it in transitively (v0.0.8 headers use uint32_t bare)
CXXFLAGS="${CXXFLAGS:-} -include cstdint" cmake ../src -DTARGET_PLATFORM=$PLAT -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PWD/../pkg" >cmake.log
make -j"$(getconf _NPROCESSORS_ONLN)" prover verifier >make.log 2>&1 || { tail -30 make.log; exit 1; }
mkdir -p ../bin && cp src/prover src/verifier ../bin/
echo "built $(cd .. && pwd)/bin/prover ($PLAT, rapidsnark $REV)"
