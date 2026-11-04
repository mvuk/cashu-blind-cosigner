#!/usr/bin/env bash
# scripts/sapling-oracle.sh: cashu-reserve on SaplingOS 🌱, ORACLE in both cells.
# Run inside `nix develop` after scripts/setup.sh and overlay/apply.sh.
#   1. rustc 1.98.1 + wasm32 (scripts/sapling-toolchain.nix -> .sapling/rust198)
#   2. the committed wasm rebuilds byte for byte (sapling-runner/guest/build.sh --check)
#   3. sapling-runner: every vector through the real co-signer, sapling-off and sapling-on
#   4. harness/oracle.sh: the same engine calls replayed on the live cells
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
D="$ROOT/.demo/shepherd/plugins/shepherd-demos"
Q="$ROOT/.demo/shepherd/.quickstart/target"
mkdir -p "$ROOT/.sapling/shim"
[[ -x "$ROOT/.sapling/rust198/bin/rustc" ]] || nix build --impure -f "$ROOT/scripts/sapling-toolchain.nix" -o "$ROOT/.sapling/rust198"
# guest/build.sh calls rustup-style `rustc +1.98.1`
printf '#!/usr/bin/env bash\n[[ "${1:-}" == +* ]] && shift\nexec "%s/.sapling/rust198/bin/rustc" "$@"\n' "$ROOT" > "$ROOT/.sapling/shim/rustc"
chmod +x "$ROOT/.sapling/shim/rustc"
(cd "$D" && PATH="$ROOT/.sapling/shim:$PATH" sapling-runner/guest/build.sh --check cashu-reserve)
(cd "$D/sapling-runner" && PATH="$ROOT/.sapling/rust198/bin:$PATH" CARGO_TARGET_DIR="$Q/sapling" \
	cargo test --release --test oracle cashu_reserve -- --nocapture)
# a co-signer with the saplingos engine (scripts/build.sh builds it)
COSIGNER_EXEC="${COSIGNER_EXEC:-$(ls -t "$Q"/demos*/release/demo-cosigner | head -1)}"
export COSIGNER_EXEC
for c in sapling-off sapling-on; do (cd "$D" && harness/oracle.sh cashu-reserve "$c"); done
