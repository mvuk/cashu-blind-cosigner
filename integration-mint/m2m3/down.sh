#!/usr/bin/env bash
# m2m3/down.sh: stop the mint and the processor started by up.sh (M1's stack is not touched).
M2M3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for f in mint processor; do p=$M2M3/run/$f.pid; [[ -f $p ]] && kill "$(cat "$p")" 2>/dev/null; rm -f "$p"; done
pkill -f "$M2M3/zk_arkoor_processor.py" 2>/dev/null
sleep 1; if lsof -nP -iTCP:19850 -iTCP:19860 -sTCP:LISTEN >/dev/null 2>&1; then echo "FAIL down: ports 19850/19860 still listening"; exit 1; fi
echo "PASS down"
