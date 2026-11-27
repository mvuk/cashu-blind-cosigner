#!/usr/bin/env bash
# integration/overlay/wallet/apply.sh: Level 2 wallet side, in SCRATCH copies only.
#   build/hub-84de67d          copy of the shepherd hub at the rev the wallet driver pins (84de67db)
#     programs/src/custody.rs  ProgramCustody: a joint program key whose program commits to the zk-blind
#                              engine ($ZK_BLIND_ENGINE) signs through the blind route: begin_musig2 and
#                              finish_musig2 call the wallet helper ($ZK_BLIND_WALLET, integration/l2/blindwallet.py),
#                              which blinds, proves and unblinds. Nothing else changes.
#   driver Cargo.toml          [patch] shepherd-programs and ark-cosign to that copy (same code, one source)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; INT="$(cd "$HERE/../.." && pwd)"
HUB=$INT/build/hub-84de67d
# the pristine hub at 84de67d: cargo's own git checkout (fetched by the stock driver's deps on a fresh machine)
PRISTINE=${ZK_HUB_84DE67D:-${CARGO_HOME:-$HOME/.cargo}/git/checkouts/shepherd-9463e3a929711b47/84de67d}
if [[ ! -d "$PRISTINE/programs" ]]; then
	(cd "$INT/build/shepherd/plugins/shepherd-demos/harness/driver" && CARGO_NET_GIT_FETCH_WITH_CLI=true cargo fetch >/dev/null)
	[[ -d "$PRISTINE/programs" ]] || PRISTINE=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/git/checkouts/shepherd-*/84de67d 2>/dev/null | head -1)
	[[ -d "$PRISTINE/programs" ]] || { echo "no shepherd 84de67d checkout (set ZK_HUB_84DE67D)" >&2; exit 1; }
fi
[[ -d "$HUB/programs" ]] || cp -R "$PRISTINE" "$HUB"
# always patch from the pristine file, so re-applying picks up overlay changes
cp "$PRISTINE/programs/src/custody.rs" "$HUB/programs/src/custody.rs"
python3 - "$HUB/programs/src/custody.rs" "$INT/build/shepherd/plugins/shepherd-demos/harness/driver/Cargo.toml" "$HUB" <<'PY'
import sys
cu, cargo, hub = sys.argv[1:4]
s = open(cu).read()
def once(marker, old, new):
    global s
    if marker in s: return
    assert s.count(old) == 1, old[:80]
    s = s.replace(old, new, 1)
once('Blind {', '''	/// A one-round solo forfeit: the partial came back with the nonce.''', '''	/// simplicityos-zk Level 2: a blind session held by the wallet helper (handle).
	Blind {
		request_digest: sha256::Hash,
		handle: String,
	},
	/// A one-round solo forfeit: the partial came back with the nonce.''')
once('| Self::Blind { request_digest, .. }', '''				| Self::SoloForfeit { request_digest, .. } => *request_digest,''',
     '''				| Self::SoloForfeit { request_digest, .. }
				| Self::Blind { request_digest, .. } => *request_digest,''')
once('fn blind_helper(', '''impl fmt::Debug for ProgramCustody {''', '''/// simplicityos-zk Level 2: the wallet helper, when this key's program commits to the zk-blind engine.
fn blind_helper(key: &ResolvedProgramKey) -> Option<String> {
	let engine = std::env::var("ZK_BLIND_ENGINE").ok()?;
	let helper = std::env::var("ZK_BLIND_WALLET").ok()?;
	(key.program().evaluator().to_string() == engine).then_some(helper)
}

/// Run the wallet helper: one JSON object on stdin, one on stdout.
fn run_blind_helper(helper: &str, request: serde_json::Value) -> anyhow::Result<serde_json::Value> {
	use std::io::Write;
	let mut child = std::process::Command::new("python3").arg(helper)
		.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit())
		.spawn().context("start the blind wallet helper")?;
	child.stdin.take().context("helper stdin")?.write_all(request.to_string().as_bytes())?;
	let out = child.wait_with_output()?;
	anyhow::ensure!(out.status.success(), "blind wallet helper failed");
	let v: serde_json::Value = serde_json::from_slice(&out.stdout).context("helper output")?;
	if let Some(r) = v.get("refused") {
		// the proof was refused or cannot exist: retrying gives the same answer; stop and free the VTXOs
		return Err(bark::custody::CustodyRefusal::new(format!("blind co-signing refused: {}", r.as_str().unwrap_or("")) ).into());
	}
	if let Some(e) = v.get("error") { anyhow::bail!("blind wallet helper: {e}"); }
	Ok(v)
}

impl fmt::Debug for ProgramCustody {''')
once('blind_helper(&key)', '''		let evidence = self.request_evidence(&key, EvidenceRequest::Spend(&input))?;
		let request_digest = request.digest();''', '''		// simplicityos-zk Level 2: blind programs never send the co-signer the transaction
		if let (ProgramKeyKind::Joint(joint), Some(helper)) = (&key.kind, blind_helper(&key)) {
			anyhow::ensure!(!self.sessions.lock().contains_key(&request.session_id), "program custody session already exists");
			let (exit_delta, expiry) = match &request.context {
				Some(OperationContext::Arkoor { input: vtxo, .. }) => (vtxo.exit_delta(), vtxo.expiry_height()),
				_ => anyhow::bail!("blind programs co-sign arkoor packages only"),
			};
			let prev = input.psbt.inputs.get(input.input_index).and_then(|i| i.witness_utxo.clone()).context("prevout")?;
			let handle = {
				use bitcoin::hashes::Hash as _;
				sha256::Hash::hash(format!("{:?}", request.session_id).as_bytes()).to_string()
			};
			let out = run_blind_helper(&helper, serde_json::json!({
				"op": "begin", "handle": handle, "cosigner": key.config.cosigner, "key": joint,
				"user_secret": self.user_keypair(&key)?.secret_key().secret_bytes().to_lower_hex_string(),
				"server": server.to_string(), "tx_hex": bitcoin::consensus::encode::serialize_hex(&input.psbt.unsigned_tx),
				"input_index": input.input_index, "prevout": [prev.value.to_sat(), prev.script_pubkey.to_hex_string()],
				"message": request.message.to_lower_hex_string(), "exit_delta": u16::from(exit_delta), "expiry": u32::from(expiry),
			}))?;
			let nonce = parse_nonce(out["nonce"].as_str().context("helper nonce")?)?;
			self.sessions.lock().insert(request.session_id, ProgramSession::Blind { request_digest: request.digest(), handle });
			return Ok(Musig2Commitment { session_id: request.session_id, public_nonce: nonce });
		}
		let evidence = self.request_evidence(&key, EvidenceRequest::Spend(&input))?;
		let request_digest = request.digest();''')
once('blind ownership attestation', '''		match &key.kind {
			ProgramKeyKind::Joint(_) => self.sign_joint(&key, SigningAction::Ownership { request: ownership }).await,''', '''		// simplicityos-zk Level 2: the blind ownership attestation (the co-signer never sees the outputs)
		// (other attestations, e.g. the VTXO status check when a coin is received, take the ordinary route)
		if let (ProgramKeyKind::Joint(joint), Some(helper), ark_cosign::legacy::protocol::OwnershipProof::Arkoor { outputs })
			= (&key.kind, blind_helper(&key), &ownership.proof) {
			use bitcoin::consensus::encode::WriteExt as _;
			use ark::encode::ProtocolEncoding as _;
			let mut pre: Vec<u8> = b"arkoor cosign attestation       ".to_vec();
			pre.extend_from_slice(&ownership.input.id().to_bytes());
			pre.emit_u32(outputs.len() as u32)?;
			for o in outputs { pre.emit_u64(o.total_amount.to_sat())?; o.policy.encode(&mut pre)?; }
			{
				use bitcoin::hashes::Hash as _;
				anyhow::ensure!(sha256::Hash::hash(&pre).to_byte_array() == *expected.as_ref(), "attestation preimage mismatch");
			}
			let handle = { use bitcoin::hashes::Hash as _; sha256::Hash::hash(&pre).to_string() };
			let out = run_blind_helper(&helper, serde_json::json!({
				"op": "own", "handle": handle, "cosigner": key.config.cosigner, "key": joint,
				"user_secret": self.user_keypair(&key)?.secret_key().secret_bytes().to_lower_hex_string(),
				"server": ownership.input.server_pubkey().to_string(),
				"preimage": pre.to_lower_hex_string(), "message": expected.as_ref().to_lower_hex_string(),
			}))?;
			let sig = schnorr::Signature::from_slice(&Vec::<u8>::from_hex(out["signature"].as_str().context("helper signature")?)?)?;
			ark::SECP.verify_schnorr(&sig, &expected, &program_key.x_only_public_key().0)
				.context("unblinded ownership signature doesn't verify")?;
			return Ok(sig);
		}
		match &key.kind {
			ProgramKeyKind::Joint(_) => self.sign_joint(&key, SigningAction::Ownership { request: ownership }).await,''')
once('ProgramSession::Blind { handle, .. } =>', '''			ProgramSession::SoloForfeit { server_nonce: expected, partial, .. } => {''', '''			ProgramSession::Blind { handle, .. } => {
				let helper = blind_helper(&key).context("blind session, but no blind helper configured")?;
				let out = run_blind_helper(&helper, serde_json::json!({
					"op": "finish", "handle": handle, "server_nonce": hex_nonce(&server_nonce),
					"server_partial": request.server_partial.map(|s| s.serialize().to_lower_hex_string()),
				}))?;
				Ok(parse_partial(out["partial"].as_str().context("helper partial")?)?)
			},
			ProgramSession::SoloForfeit { server_nonce: expected, partial, .. } => {''')
once('Some(ProgramSession::Blind { .. }) => return Ok(())', '''			Some(ProgramSession::SoloForfeit { .. }) => return Ok(()),''',
     '''			Some(ProgramSession::SoloForfeit { .. }) => return Ok(()),
			Some(ProgramSession::Blind { handle, .. }) => {
				if let Ok(helper) = std::env::var("ZK_BLIND_WALLET") {
					let _ = run_blind_helper(&helper, serde_json::json!({"op": "abort", "handle": handle}));
				}
				return Ok(());
			},''')
open(cu, 'w').write(s)
c = open(cargo).read()
if 'hub-84de67d' not in c:
    c += f'''
# simplicityos-zk Level 2: the wallet's custody with the blind route (integration/overlay/wallet)
[patch."https://gitlab.com/matthewvuk/shepherd.git"]
shepherd-programs = {{ path = "{hub}/programs" }}
ark-cosign = {{ path = "{hub}/interfaces/ark-cosign" }}
'''
    open(cargo, 'w').write(c)
PY
echo "wallet overlay applied"
