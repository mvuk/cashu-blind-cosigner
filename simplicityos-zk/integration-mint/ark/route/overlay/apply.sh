#!/usr/bin/env bash
# integration-mint/ark/route/overlay/apply.sh (copy of integration/overlay/apply.sh, + the reserve tier): put the simplicityos-zk additions into the SCRATCH copy of the
# shepherd hub (integration/build/shepherd, made by integration/setup.sh from
# ~/cashu-simplicityos/.demo/shepherd, which is never modified). Idempotent.
#   - harness/cosigner/src/zk_engine.rs   the 🌸 engine with a ZK cost tier (separate engine id,
#                                         ceiling 60,000 WU); the 40,000 WU engine is unchanged
#   - harness/cosigner: depends on simplicity-ark (same git rev as shepherd-simplicityos), and a new
#     engine set `simplicityos-zk` = the stock SimplicityOS engines + the ZK tier engine
#   - harness/cells.json: cell `zk-off` (single co-signer, engine set simplicityos-zk, port 19199+offset)
# captaind, watchmand, the wallet driver and the stock engines are not touched.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHEP="${SHEPHERD_DIR:-$HERE/../build/shepherd}"
DEMOS="$SHEP/plugins/shepherd-demos"
[[ -d "$DEMOS/harness/cosigner" ]] || { echo "no scratch shepherd at $SHEP (run integration/setup.sh)" >&2; exit 1; }
cp "$HERE/cosigner/zk_engine.rs" "$DEMOS/harness/cosigner/src/zk_engine.rs"
cp "$HERE/cosigner/blind.rs" "$DEMOS/harness/cosigner/src/blind.rs"
python3 - "$DEMOS" <<'PY'
import sys, json, pathlib
demos = pathlib.Path(sys.argv[1])
def once(path, marker, old, new):
    s = path.read_text()
    if marker in s:
        return
    assert old in s, f"{path}: anchor moved"
    path.write_text(s.replace(old, new, 1))
c = demos / "harness/cosigner/Cargo.toml"
once(c, "simplicity-ark = {", "anyhow = \"1\"\n",
     '# simplicityos-zk: the ZK tier engine calls the same simplicity-ark glue as shepherd-simplicityos\n'
     'simplicity-ark = { git = "https://gitlab.com/matthewvuk/shepherd-simplicityos.git", rev = "f4ce5a9b9c04c0a72ac500be8fc8f011478970db", default-features = false, features = ["btc"] }\n'
     'anyhow = "1"\n')
m = demos / "harness/cosigner/src/main.rs"
once(m, "mod zk_engine;", "// ---------------------------------------------------------------- engines\n",
     "// ---------------------------------------------------------------- engines\n\nmod zk_engine; // simplicityos-zk: the ZK cost tier\n\n")
once(m, '"simplicityos-zk" =>', '\t\t"simplicityos" => shepherd_simplicityos::engines(),\n',
     '\t\t"simplicityos" => shepherd_simplicityos::engines(),\n'
     '\t\t// simplicityos-zk: the stock engines (unchanged, 40,000 WU) plus the ZK tier (60,000 WU, own id)\n'
     '\t\t"simplicityos-zk" => shepherd_simplicityos::engines().into_iter()\n'
     '\t\t\t.chain([Box::new(zk_engine::SimplicityBtcZk) as Box<dyn Engine>]).collect(),\n')
# Level 2: the blind tier engine in the same set, the blind routes and the request log on `single`
once(m, "mod blind;", "mod zk_engine; // simplicityos-zk: the ZK cost tier\n",
     "mod zk_engine; // simplicityos-zk: the ZK cost tier\nmod blind; // simplicityos-zk: Level 2 blind co-signing route\n")
once(m, "SimplicityBtcZkBlind) as Box", ".chain([Box::new(zk_engine::SimplicityBtcZk) as Box<dyn Engine>]).collect(),",
     ".chain([Box::new(zk_engine::SimplicityBtcZk) as Box<dyn Engine>, Box::new(zk_engine::SimplicityBtcZkBlind) as Box<dyn Engine>]).collect(),")
once(m, "blind::router(", "\tserve(facade_router(facade).merge(engine_router(eval_registry)), &args.need(\"--listen\")?).await\n}",
     "\t// simplicityos-zk: the blind route (needs ZK_BLIND_STORE) and the verbatim request log (ZK_RECV_LOG)\n"
     "\tlet mut router = facade_router(facade).merge(engine_router(eval_registry.clone()));\n"
     "\tif std::env::var(\"ZK_BLIND_STORE\").is_ok() {\n"
     "\t\trouter = router.merge(blind::router(blind::BlindState::new(root, eval_registry)?));\n"
     "\t}\n"
     "\tlet router = router.layer(axum::middleware::from_fn(blind::log_requests));\n"
     "\tserve(router, &args.need(\"--listen\")?).await\n}")
# integration-mint/ark/route: the reserve tier engine in the same set
once(m, "SimplicityBtcZkReserve) as Box", "Box::new(zk_engine::SimplicityBtcZkBlind) as Box<dyn Engine>]).collect(),",
     "Box::new(zk_engine::SimplicityBtcZkBlind) as Box<dyn Engine>, Box::new(zk_engine::SimplicityBtcZkReserve) as Box<dyn Engine>]).collect(),")
cj = demos / "harness/cells.json"
cells = json.loads(cj.read_text())
if "zk-off" not in cells["cells"]:
    cells["cells"]["zk-off"] = {"engine": "simplicityos", "frost": "off", "label": "SimplicityOS 🌸 ZK tier × FROST ❄️ off",
                                "engines": "simplicityos-zk", "topology": "single", "port": 19199}
    cj.write_text(json.dumps(cells, indent=1, ensure_ascii=False) + "\n")
PY
echo "simplicityos-zk overlay applied to $SHEP"
