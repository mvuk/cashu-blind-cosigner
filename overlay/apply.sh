#!/usr/bin/env bash
# overlay/apply.sh: put this repo's additions into the pinned shepherd checkout
# (.demo/shepherd, cloned by scripts/setup.sh). Idempotent.
#   - shepherd-demos/demos/cashu-reserve/        fixtures + REGTEST script
#   - shepherd-demos/simplicity-runner/src/demos/cashu_reserve.rs   the program
#   - registers the demo in simplicity-runner/src/demos/mod.rs
#   - adds `sdemo <wallet> address-script ADDR` to the wallet driver
#   - keeps `sdemo receive` serving 10 s after the coin lands (the payer's commit can race its exit)
#   - SaplingOS 🌱: cashu-reserve/sapling/ (program, binding, vectors), registered in
#     sapling-runner; sapling-runner appends demos/<id>/sapling/extra-vectors.json
#   - Bithoven 🎼: the bithoven engine in the demo co-signer, bithoven-off/on cells,
#     oracle.py + run.sh + demo dispatch (same edits as shepherd-demos branch `bithoven`)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHEP="${SHEPHERD_DIR:-$HERE/../.demo/shepherd}"
DEMOS="$SHEP/plugins/shepherd-demos"
[[ -d "$DEMOS/simplicity-runner" ]] || { echo "no shepherd checkout at $SHEP (run scripts/setup.sh)" >&2; exit 1; }

cp -R "$HERE/shepherd-demos/demos/cashu-reserve" "$DEMOS/demos/"
cp "$HERE/shepherd-demos/simplicity-runner/src/demos/cashu_reserve.rs" "$DEMOS/simplicity-runner/src/demos/"

python3 - "$DEMOS" <<'PY'
import sys, pathlib
demos = pathlib.Path(sys.argv[1])
m = demos / "simplicity-runner/src/demos/mod.rs"
s = m.read_text()
if "mod cashu_reserve;" not in s:
    s = s.replace("mod btc_term_loan;", "mod btc_term_loan;\nmod cashu_reserve;", 1)
    s = s.replace("\t\tBox::new(shrincs_signer::ShrincsSigner),", "\t\tBox::new(shrincs_signer::ShrincsSigner),\n\t\tBox::new(cashu_reserve::CashuReserve),", 1)
    m.write_text(s)
d = demos / "harness/driver/src/main.rs"
s = d.read_text()
if '"address-script"' not in s:
    add = '''		"address-script" => {
			// address-script ARK_ADDR: the VTXO script an Ark address pays (cashu-simplicityos)
			let (server, delta) = d.server().await?;
			let a: ark::Address = arg(0, "ark address")?.parse()?;
			let script = a.policy().script_pubkey(server, bitcoin_ext::BlockDelta::new(delta), bitcoin_ext::BlockHeight::new(0));
			json!({"address": a.to_string(), "vtxo_script_hex": hex::encode(script.as_bytes())})
		}
'''
    anchor = '\t\t"sync" => {'
    assert anchor in s, "driver anchor moved"
    s = s.replace(anchor, add + anchor, 1)
grace = "\t\t\t\tif !coins.is_empty() {\n"
if "cashu-simplicityos: grace" not in s:
    assert grace in s, "receive loop moved"
    s = s.replace(grace, grace + "\t\t\t\t\t// cashu-simplicityos: grace for the payer's commit (an ack that can race this exit)\n\t\t\t\t\ttokio::time::sleep(Duration::from_secs(10)).await;\n", 1)
# signet: SDEMO_NETWORK picks the network; ESPLORA_URL replaces bitcoind RPC (a public Ark server, no local node)
net_old = "fn network() -> bitcoin::Network {\n\tBarkNetwork::Regtest.as_bitcoin()\n}"
if "SDEMO_NETWORK" not in s:
    assert net_old in s, "network() moved"
    s = s.replace(net_old, '''fn network() -> bitcoin::Network {
	// cashu-simplicityos: SDEMO_NETWORK=signet for a public signet Ark server
	match std::env::var("SDEMO_NETWORK").as_deref() {
		Ok("signet") => BarkNetwork::Signet.as_bitcoin(),
		_ => BarkNetwork::Regtest.as_bitcoin(),
	}
}''', 1)
    cfg_old = '''	cfg.bitcoind_address = Some(env("BTC_RPC_URL")?);
	cfg.bitcoind_user = Some(env("BTC_RPC_USER")?);
	cfg.bitcoind_pass = Some(env("BTC_RPC_PASS")?.into());
	cfg.bitcoind_cookiefile = None;
	cfg.esplora_address = None;'''
    assert cfg_old in s, "config() moved"
    s = s.replace(cfg_old, '''	if let Ok(e) = std::env::var("ESPLORA_URL") {
		// cashu-simplicityos: chain data from esplora, no bitcoind
		cfg.bitcoind_address = None;
		cfg.bitcoind_user = None;
		cfg.bitcoind_pass = None;
		cfg.bitcoind_cookiefile = None;
		cfg.esplora_address = Some(e);
	} else {
		cfg.bitcoind_address = Some(env("BTC_RPC_URL")?);
		cfg.bitcoind_user = Some(env("BTC_RPC_USER")?);
		cfg.bitcoind_pass = Some(env("BTC_RPC_PASS")?.into());
		cfg.bitcoind_cookiefile = None;
		cfg.esplora_address = None;
	}''', 1)
# signet over HTTPS: rustls needs a process-wide crypto provider installed
main_old = "#[tokio::main]\nasync fn main() {\n"
if "install_default" not in s:
    assert main_old in s, "main() moved"
    s = s.replace(main_old, main_old + "\tlet _ = rustls::crypto::ring::default_provider().install_default(); // cashu-simplicityos: HTTPS (signet)\n", 1)
d.write_text(s)
c = demos / "harness/driver/Cargo.toml"
t = c.read_text()
if "\nrustls =" not in t:
    t = t.replace("[dependencies]\n", '[dependencies]\nrustls = { version = "0.23", default-features = false, features = ["ring", "std"] }\n', 1)
    c.write_text(t)
PY
echo "overlay applied to $SHEP"

# --- Bithoven 🎼 (shepherd-bithovenos) -----------------------------------------
# The engine is not on gitlab yet: the co-signer build maps its URL to a local
# clone (BITHOVEN_DIR, default ~/asia-talks/repos/shepherd-bithovenos) with
# GIT_CONFIG url.insteadOf, see scripts/build.sh.
BITHOVEN_REV="${BITHOVEN_REV:-$(git -C "${BITHOVEN_DIR:-$HOME/asia-talks/repos/shepherd-bithovenos}" rev-parse HEAD 2>/dev/null || echo "")}"
python3 - "$DEMOS" "$BITHOVEN_REV" <<'PY'
import sys, json, glob, pathlib
demos, rev = pathlib.Path(sys.argv[1]), sys.argv[2]
def once(path, marker, old, new):
    s = path.read_text()
    if marker in s:
        return
    assert old in s, f"{path}: anchor moved"
    path.write_text(s.replace(old, new, 1))
# co-signer: dependency + registry
if rev:
    once(demos / "harness/cosigner/Cargo.toml", "shepherd-bithovenos", "shepherd-simplicityos = { git",
         f'shepherd-bithovenos = {{ git = "https://gitlab.com/matthewvuk/shepherd-bithovenos.git", rev = "{rev}" }}\nshepherd-simplicityos = {{ git')
m = demos / "harness/cosigner/src/main.rs"
once(m, "shepherd_bithovenos::engines()", "shepherd_saplingos::engines().into_iter().chain(shepherd_simplicityos::engines()).collect()",
     "shepherd_saplingos::engines().into_iter().chain(shepherd_simplicityos::engines()).chain(shepherd_bithovenos::engines()).collect()")
once(m, '"bithoven" =>', '\t\t"simplicityos" => shepherd_simplicityos::engines(),\n',
     '\t\t"simplicityos" => shepherd_simplicityos::engines(),\n\t\t"bithovenos" => shepherd_bithovenos::engines(),\n')
# cells
c = demos / "harness/cells.json"
cells = json.loads(c.read_text())
if "bithoven-off" not in cells["cells"]:
    cells["cells"]["bithoven-off"] = {"engine": "bithovenos", "frost": "off", "label": "BithovenOS 🎼 × FROST ❄️ off", "engines": "bithovenos", "topology": "single", "port": 19240}
    cells["cells"]["bithoven-on"] = {"engine": "bithovenos", "frost": "on", "label": "BithovenOS 🎼 × FROST ❄️ on", "engines": "bithovenos", "topology": "panel", "port": 19245, "members": [19246, 19247, 19248], "dkg_members": [19460, 19461, 19462], "t": 2, "n": 3}
    cells["grid"] += ["bithoven-off", "bithoven-on"]
    c.write_text(json.dumps(cells, indent=1, ensure_ascii=False) + "\n")
# oracle.py, run.sh
o = demos / "harness/lib/oracle.py"
once(o, '"bithovenos": (', '    "simplicityos": (os.path.join(H, "bin/simplicityos-conformance"), "simplicityos-engine"),\n}',
     '    "simplicityos": (os.path.join(H, "bin/simplicityos-conformance"), "simplicityos-engine"),\n    "bithovenos": (os.path.join(H, "bin/bithovenos-conformance"), "bithovenos-engine"),\n}')
once(o, '"bithovenos": "bithoven"', 'SUB = {"saplingos": "sapling", "simplicityos": "simplicity"}',
     'SUB = {"saplingos": "sapling", "simplicityos": "simplicity", "bithovenos": "bithoven"}\nADAPTER_REV["bithovenos"] = "shepherd-bithovenos"')
once(o, '"simplicityos", "bithovenos"]', 'engines = ["saplingos", "simplicityos"] if', 'engines = ["saplingos", "simplicityos", "bithovenos"] if')
# demo dispatch: a bithoven arm in the standard dispatcher, a guard in the bespoke ones
guard = '# BithovenOS 🎼 (shepherd-bithovenos): its own script when the demo has one.\nif [[ "$ENGINE" == bithovenos ]]; then\n\t[[ -f "$DEMO_DIR/bithoven/e2e.sh" ]] \u0026\u0026 exec bash "$DEMO_DIR/bithoven/e2e.sh"\n\tskip "no BithovenOS e2e for this demo"\nfi\n'
import re
for f in demos.glob("demos/*/e2e.sh"):
    s = f.read_text()
    m = re.search(r'^\. "\$HARNESS/lib\.sh"[^\n]*\n', s, re.M)
    if "bithovenos" in s or not m:
        continue  # txid-change-hazard-d60 delegates to the guarded txid-change-hazard
    f.write_text(s[:m.end()] + guard + s[m.end():])
PY


# --- SaplingOS 🌱 (shepherd-saplingos, sapling-runner) ------------------------
# cashu-reserve/sapling/ is copied with the demo dir above. Register its binding
# and the oracle test, and let the runner append sapling/extra-vectors.json (the
# SimplicityOS program's 15 vectors) the way simplicity-runner appends its own.
python3 - "$DEMOS" <<'PY'
import sys, pathlib, subprocess
demos = pathlib.Path(sys.argv[1])
r = demos / "sapling-runner"
subprocess.run([sys.executable, "add_demo.py", "cashu_reserve", "cashu-reserve", "CashuReserve"], cwd=r, check=True)
lib = r / "src/lib.rs"
s = lib.read_text()
old = """	let (doc, sha) = load_vectors(demo.id())?;\n\tlet mut fx = Fixtures::load(&doc)?;"""
new = """	let (mut doc, sha) = load_vectors(demo.id())?;
	// cashu-simplicityos: vectors kept beside the program (sapling/extra-vectors.json) are appended.
	let extra = demos_root().join("demos").join(demo.id()).join("sapling/extra-vectors.json");
	if extra.exists() {
		let x: Value = serde_json::from_slice(&std::fs::read(&extra)?)?;
		doc["vectors"].as_array_mut().context("vectors")?.extend(x["vectors"].as_array().cloned().unwrap_or_default());
	}
	let mut fx = Fixtures::load(&doc)?;"""
if "sapling/extra-vectors.json" not in s:
    assert old in s, "run_demo moved"
    lib.write_text(s.replace(old, new, 1))
PY
