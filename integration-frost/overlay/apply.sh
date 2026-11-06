#!/usr/bin/env bash
# integration-frost/overlay/apply.sh: the simplicityos-zk FROST-panel additions, applied to the SCRATCH
# shepherd copy in integration-frost/build/shepherd (from ~/cashu-simplicityos/.demo/shepherd, never modified).
#   1. apply-zk.sh: a snapshot copy of integration/overlay/apply.sh (ZK tier engine d8af971f, engine set
#      simplicityos-zk); its inputs are the snapshot copies in overlay/cosigner/
#   2. main.rs: engine set `permissive-zk` = `permissive` (approve-all, the untrusted coordinator's
#      pre-check) extended to the ZK tier engine ids, so a coordinator can route ZK-tier programs while
#      every refusal still comes from the members
#   3. cells.json: zkf-on (2-of-3) and zkf-on-3of5 (3-of-5), members on `simplicityos-zk`
#   4. cell.sh: the coordinator takes `coordinator_engines` from cells.json; each member gets its own
#      ZK_VIEW_DUMP dir (so the receipts show which member ran the verifier on which view)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHEP="${SHEPHERD_DIR:-$HERE/../build/shepherd}"
DEMOS="$SHEP/plugins/shepherd-demos"
SHEPHERD_DIR="$SHEP" bash "$HERE/apply-zk.sh"
python3 - "$DEMOS" <<'PY'
import sys, json, pathlib
demos = pathlib.Path(sys.argv[1])
def once(path, marker, old, new):
    s = path.read_text()
    if marker in s: return
    assert old in s, f"{path}: anchor moved"
    path.write_text(s.replace(old, new, 1))
m = demos / "harness/cosigner/src/main.rs"
once(m, '"permissive-zk" =>', '\t\t"permissive" => all_engines().into_iter()\n',
     '\t\t// simplicityos-zk FROST: the coordinator\'s approve-all pre-check, ZK tier ids included\n'
     '\t\t"permissive-zk" => all_engines().into_iter()\n'
     '\t\t\t.chain([Box::new(zk_engine::SimplicityBtcZk) as Box<dyn Engine>, Box::new(zk_engine::SimplicityBtcZkBlind) as Box<dyn Engine>])\n'
     '\t\t\t.map(|e| Box::new(Permissive(e.info().id)) as Box<dyn Engine>)\n'
     '\t\t\t.collect(),\n'
     '\t\t"permissive" => all_engines().into_iter()\n')
cj = demos / "harness/cells.json"
cells = json.loads(cj.read_text())
# base ports (+ QS_PORT_OFFSET 580 = 19780-19790): inside integration-frost's 19740-19799 block
cells["cells"]["zkf-on"] = {"engine": "simplicityos", "frost": "on", "label": "SimplicityOS 🌸 ZK tier × FROST ❄️ on (2-of-3)",
    "engines": "simplicityos-zk", "coordinator_engines": "permissive-zk", "topology": "panel",
    "port": 19200, "members": [19201, 19202, 19203], "t": 2, "n": 3}
cells["cells"]["zkf-on-3of5"] = {"engine": "simplicityos", "frost": "on", "label": "SimplicityOS 🌸 ZK tier × FROST ❄️ on (3-of-5)",
    "engines": "simplicityos-zk", "coordinator_engines": "permissive-zk", "topology": "panel",
    "port": 19205, "members": [19206, 19207, 19208, 19209, 19210], "t": 3, "n": 5}
cj.write_text(json.dumps(cells, indent=1, ensure_ascii=False) + "\n")
c = demos / "harness/cell.sh"
once(c, "coordinator_engines", '\t\t\tnohup "$COSIGNER_EXEC" coordinator --public',
     '\t\t\tce=(); cen=$(cellget "$cell" coordinator_engines 2>/dev/null || true); [[ -n "$cen" ]] && ce=(--engines "$cen")\n'
     '\t\t\tnohup "$COSIGNER_EXEC" coordinator "${ce[@]}" --public')
once(c, "member-$i\" \"$COSIGNER_EXEC\"", '\tnohup "$COSIGNER_EXEC" member --share',
     '\tnohup env ${ZK_VIEW_DUMP:+ZK_VIEW_DUMP="$ZK_VIEW_DUMP/member-$i"} "$COSIGNER_EXEC" member --share')
PY
echo "integration-frost overlay applied to $SHEP"
