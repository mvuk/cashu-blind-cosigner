// SPDX-License-Identifier: MPL-2.0
//! simplicityos-zk Level 2: the blind co-signing route (integration overlay of demo-cosigner `single`).
//!
//!   POST /v1/blind/commit  {protocol, key: ProgramKey, server, exit_delta, expiry, stage, com}
//!        -> {session, R_S1, R_S2, S}
//!        The client commits to Com = Poseidon(m, beta, rho) BEFORE it sees the nonce (commit-before-nonce);
//!        b_S = H(R_S1 || R_S2 || Com) then binds the session to it.
//!   POST /v1/blind/sign    {protocol, session, c, envelope}
//!        -> {s}   s = r1 + b_S r2 + c x   (x: S's secret for this program, as for /v1 joint signing)
//!        The OS core builds the blind view ITSELF from (c, R_S*, Com, the coin record) and has the engine
//!        (the zk-blind tier) judge the proof on it. It never receives the transaction, m, amounts or outputs.
//!
//! Nonce rules (tests/README.md findings: ROS):
//!  - at most ONE open nonce per (program key C, stage); a second commit while one is open is refused.
//!    An arkoor payment needs two signatures at once (checkpoint input and the checkpoint output: stages
//!    'vtxo' and 'checkpoint'), so a key has at most two open nonces, one per stage;
//!  - every session id is written to a store on disk (ZK_BLIND_STORE) when it opens and again when it is
//!    consumed, before anything else happens. r1, r2 live only in memory: after a restart every session
//!    the store knows is refused, and nothing is ever restored from client data;
//!  - open sessions expire after 900 s (and are then burned, not reusable).
//!
//! The public math (coin keys, factors, the blind view) is level2-blind/nested's, run by
//! integration/l2/cosigner_view.py ($ZK_BLIND_VIEW_HELPER); keys and nonces stay here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, ensure, Context, Result};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::{rand::rngs::OsRng, rand::RngCore, PublicKey, Scalar, Secp256k1, SecretKey};
use serde_json::{json, Value};

use ark_cosign::{program_derivation_path, ProgramKey};
use engine_api::{ArkView, Decision, ProgramCommitment, ViewKind};
use shepherd_cosigner::registry::EngineRegistry;

use crate::zk_engine::{blind_view_spk, SimplicityBtcZkBlind};

pub const PROTOCOL: &str = "simplicityos-zk/blind/1";
/// open-session lifetime: one proof takes ~1-2 min under load and a payment proves its signatures one after another
const LIFETIME: Duration = Duration::from_secs(900);

struct Open {
	r1: SecretKey,
	r2: SecretKey,
	slot: String,
	created: Instant,
	key: ProgramKey,
	server: PublicKey,
	exit_delta: u16,
	expiry: u32,
	stage: String,
	com: [u8; 32],
	r_s1: PublicKey,
	r_s2: PublicKey,
}

pub struct BlindState {
	root: Xpriv,
	xpub: Xpub,
	registry: Arc<EngineRegistry>,
	open: Mutex<HashMap<String, Open>>,
	store: std::path::PathBuf,
	helper: String,
	log: Option<Mutex<std::fs::File>>,
}

impl BlindState {
	pub fn new(root: Xpriv, registry: Arc<EngineRegistry>) -> Result<Arc<Self>> {
		let store = std::path::PathBuf::from(std::env::var("ZK_BLIND_STORE").context("ZK_BLIND_STORE is not set")?);
		std::fs::create_dir_all(&store)?;
		let helper = std::env::var("ZK_BLIND_VIEW_HELPER").context("ZK_BLIND_VIEW_HELPER is not set")?;
		let log = std::env::var("ZK_BLIND_LOG").ok().map(|p| std::fs::OpenOptions::new().create(true).append(true).open(p)).transpose()?.map(Mutex::new);
		let xpub = Xpub::from_priv(&Secp256k1::new(), &root);
		Ok(Arc::new(Self { root, xpub, registry, open: Mutex::new(HashMap::new()), store, helper, log }))
	}

	fn log(&self, v: Value) {
		eprintln!("{v}");
		if let Some(f) = &self.log {
			use std::io::Write;
			let _ = writeln!(f.lock().unwrap(), "{v}");
		}
	}

	fn record(&self, session: &str, state: &str, extra: Value) -> Result<()> {
		let path = self.store.join(format!("{session}.json"));
		let v = json!({"session": session, "state": state, "at": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs(), "extra": extra});
		let tmp = self.store.join(format!("{session}.json.tmp"));
		std::fs::write(&tmp, v.to_string())?;
		std::fs::rename(&tmp, &path)?;
		// fsync the directory entry so a crash right after cannot resurrect the session
		if let Ok(d) = std::fs::File::open(&self.store) { let _ = d.sync_all(); }
		Ok(())
	}

	/// S's secret for this program, normalised to the even point (as SingleKeyTopology::keypair), and the
	/// parity of the raw derived child (sigma: 1 when S = -(K + T G)).
	fn secret(&self, key: &ProgramKey) -> Result<(SecretKey, u8)> {
		let secp = Secp256k1::new();
		let derived = self.root.derive_priv(&secp, &program_derivation_path(key.program.id()))?;
		let raw = derived.private_key;
		let odd = raw.public_key(&secp).serialize()[0] == 3;
		let even = if odd { raw.negate() } else { raw };
		ensure!(even.public_key(&secp) == key.program_pubkey()?, "derived key differs from the program key");
		Ok((even, odd as u8))
	}
}

fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
	let t = sha256::Hash::hash(tag.as_bytes());
	let mut e = sha256::Hash::engine();
	e.input(t.as_byte_array()); e.input(t.as_byte_array());
	for p in parts { e.input(p); }
	sha256::Hash::from_engine(e).to_byte_array()
}

fn scalar(b: [u8; 32]) -> Result<Scalar> { Scalar::from_be_bytes(b).map_err(|_| anyhow!("scalar out of range")) }

fn hex32(s: &str) -> Result<[u8; 32]> {
	hex::decode(s)?.try_into().map_err(|_| anyhow!("want 32 bytes"))
}

fn err(code: StatusCode, msg: String) -> Response {
	(code, Json(json!({"protocol": PROTOCOL, "error": msg}))).into_response()
}

async fn commit(State(st): State<Arc<BlindState>>, Json(req): Json<Value>) -> Response {
	match tokio::task::spawn_blocking(move || commit_inner(&st, &req)).await {
		Ok(Ok(v)) => Json(v).into_response(),
		Ok(Err(e)) => err(StatusCode::CONFLICT, format!("{e:#}")),
		Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
	}
}

fn commit_inner(st: &BlindState, req: &Value) -> Result<Value> {
	ensure!(req["protocol"] == PROTOCOL, "unsupported protocol");
	let key: ProgramKey = serde_json::from_value(req["key"].clone()).context("key")?;
	ensure!(key.root == st.xpub, "wrong attested program root");
	ensure!(key.program.evaluator().to_byte_array() == SimplicityBtcZkBlind.info_id(), "not a blind (zk-blind tier) program");
	let server = PublicKey::from_slice(&hex::decode(req["server"].as_str().context("server")?)?)?;
	let exit_delta = req["exit_delta"].as_u64().context("exit_delta")? as u16;
	let expiry = req["expiry"].as_u64().context("expiry")? as u32;
	let stage = req["stage"].as_str().context("stage")?.to_string();
	ensure!(stage == "vtxo" || stage == "checkpoint" || stage == "ownership", "stage: vtxo | checkpoint | ownership");
	let com = hex32(req["com"].as_str().context("com")?)?;
	let _ = st.secret(&key)?;                                        // identity check before any nonce
	let slot = format!("{}:{stage}", key.public_key()?);
	let mut open = st.open.lock().unwrap();
	// expire stale sessions (burned: the store already says open, and r1/r2 are dropped)
	let stale: Vec<String> = open.iter().filter(|(_, o)| o.created.elapsed() > LIFETIME).map(|(k, _)| k.clone()).collect();
	for s in stale { open.remove(&s); let _ = st.record(&s, "expired", json!({})); }
	if let Some((sid, _)) = open.iter().find(|(_, o)| o.slot == slot) {
		st.log(json!({"op": "blind/commit", "refused": "a nonce is already open for this key and stage", "open_session": sid}));
		anyhow::bail!("ROS guard: a nonce is already open for this key and stage (session {sid}); one open nonce per key and stage");
	}
	let secp = Secp256k1::new();
	let mut b = [0u8; 32];
	OsRng.fill_bytes(&mut b); let r1 = SecretKey::from_slice(&b)?;
	OsRng.fill_bytes(&mut b); let r2 = SecretKey::from_slice(&b)?;
	OsRng.fill_bytes(&mut b); let session = hex::encode(b);
	let (r_s1, r_s2) = (r1.public_key(&secp), r2.public_key(&secp));
	st.record(&session, "open", json!({"slot": slot, "stage": stage}))?;   // persisted before the nonce leaves
	open.insert(session.clone(), Open { r1, r2, slot, created: Instant::now(), key: key.clone(), server, exit_delta, expiry, stage, com, r_s1, r_s2 });
	st.log(json!({"op": "blind/commit", "session": session}));
	Ok(json!({"protocol": PROTOCOL, "session": session, "R_S1": hex::encode(r_s1.serialize()), "R_S2": hex::encode(r_s2.serialize()),
		"S": hex::encode(key.program_pubkey()?.serialize())}))
}

async fn sign(State(st): State<Arc<BlindState>>, Json(req): Json<Value>) -> Response {
	match tokio::task::spawn_blocking(move || sign_inner(&st, &req)).await {
		Ok(Ok(v)) => Json(v).into_response(),
		Ok(Err(e)) => err(StatusCode::FORBIDDEN, format!("{e:#}")),
		Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
	}
}

fn sign_inner(st: &BlindState, req: &Value) -> Result<Value> {
	ensure!(req["protocol"] == PROTOCOL, "unsupported protocol");
	let session = req["session"].as_str().context("session")?.to_string();
	// consume first: whatever happens below, this nonce never signs again
	let o = st.open.lock().unwrap().remove(&session);
	let Some(o) = o else {
		let known = st.store.join(format!("{session}.json")).exists();
		st.log(json!({"op": "blind/sign", "session": session, "refused": if known { "nonce already used, expired or lost in a restart" } else { "unknown session" }}));
		anyhow::bail!(if known { "session refused: its nonce was already used, expired, or lost in a restart (never restored)" } else { "unknown session" });
	};
	st.record(&session, "used", json!({}))?;
	ensure!(o.created.elapsed() <= LIFETIME, "session expired");
	let c = hex32(req["c"].as_str().context("c")?)?;
	let envelope = hex::decode(req["envelope"].as_str().context("envelope")?)?;
	let (x, sigma) = st.secret(&o.key)?;
	// the OS core builds the blind view itself (public math in the helper; no secrets leave this process)
	let q = json!({"U": hex::encode(o.key.user_pubkey.serialize()), "S": hex::encode(o.key.program_pubkey()?.serialize()),
		"A": hex::encode(o.server.serialize()), "exit_delta": o.exit_delta, "expiry": o.expiry, "stage": o.stage,
		"c": hex::encode(c), "R_S1": hex::encode(o.r_s1.serialize()), "R_S2": hex::encode(o.r_s2.serialize()),
		"com": hex::encode(o.com), "sigma": sigma});
	let out = std::process::Command::new("python3").arg(&st.helper).arg(q.to_string()).output()?;
	ensure!(out.status.success(), "blind view helper: {}", String::from_utf8_lossy(&out.stderr));
	let v: Value = serde_json::from_slice(&out.stdout)?;
	let tx = hex::decode(v["tx"].as_str().context("view tx")?)?;
	ensure!(blind_view_spk(&tx).is_some(), "helper did not build a blind view");
	let b_s = hex32(v["b_S"].as_str().context("b_S")?)?;
	let h = tagged("SimplicityOS/blind-noncecoef", &[&o.r_s1.serialize(), &o.r_s2.serialize(), &o.com]);
	ensure!(b_s == h, "b_S mismatch between the OS core and the view helper");
	// spends: the coin's own program (its policy verifier); the ownership attestation: this co-signer's
	// ownership verifier (ZK_BLIND_OWN_CMR), the same for every blind coin (it checks the message domain only)
	let cmr = if o.stage == "ownership" {
		hex32(&std::env::var("ZK_BLIND_OWN_CMR").context("ZK_BLIND_OWN_CMR is not set")?)?.to_vec()
	} else { o.key.program.program().to_vec() };
	let program = ProgramCommitment::new(engine_api::EngineId(SimplicityBtcZkBlind.info_id()), cmr, o.key.program.parameters().to_vec())
		.map_err(|e| anyhow!("{e}"))?;
	let view = ArkView::new(ViewKind::Native, tx, 0, vec![engine_api::Prevout::new(0, vec![])], [0u8; 32]);
	let engine = st.registry.get(&program.engine).context("zk-blind engine not in this registry")?;
	let verdict = engine.evaluate(&program, &view, &envelope);
	let accepted = matches!(&verdict, Ok(v) if v.decision == Decision::Accept);
	st.log(json!({"op": "blind/sign", "session": session, "view_outputs_hash": v["outputs_hash"], "accepted": accepted,
		"verdict": format!("{verdict:?}")}));
	ensure!(accepted, "proof refused: no partial signature ({verdict:?})");
	// s = r1 + b_S r2 + c x  (mod n)
	let t1 = o.r2.mul_tweak(&scalar(b_s)?)?;
	let t2 = x.mul_tweak(&scalar(c)?)?;
	let s = o.r1.add_tweak(&Scalar::from(t1))?.add_tweak(&Scalar::from(t2))?;
	Ok(json!({"protocol": PROTOCOL, "s": hex::encode(s.secret_bytes())}))
}

impl SimplicityBtcZkBlind {
	pub fn info_id(&self) -> [u8; 32] { engine_api::Engine::info(self).id.0 }
}

/// Burn an open session (the wallet abandoned it): it can never sign. Unknown or used sessions: no-op.
async fn cancel(State(st): State<Arc<BlindState>>, Json(req): Json<Value>) -> Response {
	let Some(session) = req["session"].as_str().map(str::to_string) else { return err(StatusCode::BAD_REQUEST, "session".into()) };
	let removed = st.open.lock().unwrap().remove(&session).is_some();
	if removed { let _ = st.record(&session, "cancelled", json!({})); }
	st.log(json!({"op": "blind/cancel", "session": session, "was_open": removed}));
	Json(json!({"protocol": PROTOCOL, "cancelled": removed})).into_response()
}

pub fn router(state: Arc<BlindState>) -> Router {
	Router::new()
		.route("/v1/blind/cancel", post(cancel))
		.route("/v1/blind/commit", post(commit))
		.route("/v1/blind/sign", post(sign))
		.layer(axum::extract::DefaultBodyLimit::max(1 << 20))
		.with_state(state)
}

/// Every request this co-signer process receives, on every route, verbatim (ZK_RECV_LOG), so the
/// integration can scan it for the payment's transaction, outputs and amounts.
pub async fn log_requests(req: Request, next: Next) -> Response {
	let Ok(path) = std::env::var("ZK_RECV_LOG") else { return next.run(req).await };
	let (parts, body) = req.into_parts();
	let bytes = match axum::body::to_bytes(body, 16 << 20).await {
		Ok(b) => b,
		Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
	};
	let line = json!({"at": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0),
		"method": parts.method.as_str(), "path": parts.uri.path(), "body_hex": hex::encode(&bytes)});
	if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
		use std::io::Write;
		let _ = writeln!(f, "{line}");
	}
	next.run(Request::from_parts(parts, Body::from(bytes))).await
}
