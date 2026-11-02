#!/usr/bin/env bash
# scripts/up.sh: start the regtest stack (bitcoind, postgres, captaind,
# watchmand) and the co-signer cell ($QS_CELL, default simplicity-off).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export BITCOIND_EXEC=${BITCOIND_EXEC:-$(command -v bitcoind)} BITCOIN_CLI_EXEC=${BITCOIN_CLI_EXEC:-$(command -v bitcoin-cli)}
export POSTGRES_BINS=${POSTGRES_BINS:-$(dirname "$(command -v postgres)")}
cd "$ROOT/.demo/shepherd" && QS_SKIP_BUILD=1 ./quickstart/up.sh
