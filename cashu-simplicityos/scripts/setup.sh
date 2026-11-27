#!/usr/bin/env bash
# scripts/setup.sh: fetch the pinned sources into .demo/ and apply the overlay.
#   shepherd (hub + plugin submodules)  gitlab.com/matthewvuk/shepherd   @ SHEPHERD_REV
#   cdk                                 github.com/cashubtc/cdk          @ CDK_REV
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SHEPHERD_REV=7b2ce06dea44e7ecfd444df4aeb68a75e61bc445
CDK_REV=8006cc3055d44716972cdf74b02f9c1b4a2716dc
mkdir -p "$ROOT/.demo"; cd "$ROOT/.demo"
[[ -d shepherd/.git ]] || git clone -q --recursive https://gitlab.com/matthewvuk/shepherd.git shepherd
git -C shepherd -c advice.detachedHead=false checkout -q "$SHEPHERD_REV" && git -C shepherd submodule update -q --init
[[ -d cdk/.git ]] || git clone -q https://github.com/cashubtc/cdk.git cdk
git -C cdk -c advice.detachedHead=false checkout -q "$CDK_REV"
"$ROOT/overlay/apply.sh"
ln -sfn ../../../.quickstart/target/srun shepherd/plugins/shepherd-demos/simplicity-runner/target
echo "sources ready in $ROOT/.demo (shepherd ${SHEPHERD_REV:0:8}, cdk ${CDK_REV:0:8})"
