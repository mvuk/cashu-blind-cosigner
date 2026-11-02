#!/usr/bin/env bash
# scripts/demo-all.sh: every milestone, in order, in one cell ($QS_CELL).
#   M0  shepherd's quickstart tour: a SimplicityOS program coin
#   M1  the cashu-reserve program on Ark: melt-only, caps, velocity, floor, offline exit
#   M2+M3  a real CDK mint in front of that reserve
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export QS_CELL=${QS_CELL:-simplicity-off}
rc=0
echo "### M0 (quickstart tour)"; (cd "$ROOT/.demo/shepherd" && ./quickstart/demo.sh) || rc=1
echo "### M1 (cashu-reserve on Ark)"; bash -c ". '$ROOT/.demo/shepherd/quickstart/common.sh'; \$HARNESS/run.sh cashu-reserve $QS_CELL" || rc=1
echo "### M2+M3 (CDK mint)"; "$ROOT/scripts/cashu-mint.sh" || rc=1
exit $rc
