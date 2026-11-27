#!/usr/bin/env bash
# m2m3/go.sh: wait until M1 is idle (run-m1.sh restarts the co-signer and moves a dev clock), then up, run, down.
M2M3="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; ZK="$(cd "$M2M3/../.." && pwd)"   # ~/simplicityos-zk on the Mac
busy() { pgrep -f '^bash .*integration-mint/run-m1\.sh|python3 .*integration-mint/m1\.py|bin/python3 .*integration-mint/blindpay\.py' >/dev/null || [[ -d $ZK/.heavy.lock ]]; }
idle=0; for i in $(seq 1000); do if busy; then idle=0; else idle=$((idle+5)); fi; [[ $idle -ge ${IDLE_S:-45} ]] && break; sleep 5; done
echo "M1 idle at $(date +%T)"
"$M2M3/down.sh" >/dev/null; rm -f "$M2M3/run/current"
"$M2M3/up.sh" || exit 1
"$M2M3/run.sh"; rc=$?
"$M2M3/down.sh"
exit $rc
