#!/usr/bin/env bash
# overlay/apply.sh: put this repo's additions into the pinned shepherd checkout
# (.demo/shepherd, cloned by scripts/setup.sh). Idempotent.
#   - shepherd-demos/demos/cashu-reserve/        fixtures + REGTEST script
#   - shepherd-demos/simplicity-runner/src/demos/cashu_reserve.rs   the program
#   - registers the demo in simplicity-runner/src/demos/mod.rs
#   - adds `sdemo <wallet> address-script ADDR` to the wallet driver
#   - keeps `sdemo receive` serving 10 s after the coin lands (the payer's commit can race its exit)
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
