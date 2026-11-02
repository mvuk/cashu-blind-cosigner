#!/usr/bin/env bash
# scripts/down.sh [--wipe]: stop the stack (and delete chain/server/wallet state with --wipe).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/.demo/shepherd" && ./quickstart/down.sh "$@"
