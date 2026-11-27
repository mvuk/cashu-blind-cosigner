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
//!
//! integration-mint/ark/route: the ZK Cashu reserve on Ark (ARK-BACKEND.md). A reserve is a blind program key
//! under the zk-reserve engine with a per-reserve record (POST /v1/reserve/register). A melt with change is four
//! blind signatures, stages:
//!   own-reserve   the ownership attestation (two outputs), verifier cmrs.own
//!   vtxo-reserve  VTXO -> checkpoint tx, all the reserve rules, verifier cmrs.vtxo; S advances on accept
//!   cp-reserve    checkpoint -> arkoor tx, output 0 = the payment (Kreq slot 0), output 1 = the change (Kreq slot =
//!                 the reserve's own VTXO key, computed here); verifier cmrs.cp
//! For reserve stages the OS core first checks natively (as integration-mint/cosignerd.py): Q's (path 0) or Op's
//! (path 1) BIP340 signature on Ac, L's signature on (C, Lc, t) and t within 600 s of its own clock (taken at
//! commit and returned there as `now`). The view adds S_old, S_new, Lc, Ac, now, path, output (layout in the helper).
//! The ROS guard is keyed by (key, stage, output index): 3a and 3b may be open together, each bound to its own Com.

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

use crate::zk_engine::{blind_view_spk, SimplicityBtcZkBlind, SimplicityBtcZkReserve};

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
	/// reserve stages: the output index (cp-reserve 0 | 1, else 0), the clock at commit, S at commit
	output: u32,
	now: u64,
	s_at_commit: Option<String>,
}

pub const FRESH_S: u64 = 600;
const LIAB_TAG: &str = "CashuReserve/liabilities-commit/v1";
const AUTH_TAG: &str = "CashuReserve/authorise-commit/v1";
pub const RESERVE_STAGES: [&str; 3] = ["own-reserve", "vtxo-reserve", "cp-reserve"];

pub struct BlindState {
	root: Xpriv,
	xpub: Xpub,
	registry: Arc<EngineRegistry>,
	open: Mutex<HashMap<String, Open>>,
	store: std::path::PathBuf,
	helper: String,
	log: Option<Mutex<std::fs::File>>,
	/// the per-reserve records: {clock_offset, reserves: {<joint key hex>: {C, S, L_x, Q_x, Op_x, recovery_spk, cmrs, ac_used}}}
	reserves: Mutex<()>,
	reserve_path: std::path::PathBuf,
}

impl BlindState {
	pub fn new(root: Xpriv, registry: Arc<EngineRegistry>) -> Result<Arc<Self>> {
		let store = std::path::PathBuf::from(std::env::var("ZK_BLIND_STORE").context("ZK_BLIND_STORE is not set")?);
		std::fs::create_dir_all(&store)?;
		let helper = std::env::var("ZK_BLIND_VIEW_HELPER").context("ZK_BLIND_VIEW_HELPER is not set")?;
		let log = std::env::var("ZK_BLIND_LOG").ok().map(|p| std::fs::OpenOptions::new().create(true).append(true).open(p)).transpose()?.map(Mutex::new);
		let xpub = Xpub::from_priv(&Secp256k1::new(), &root);
		let reserve_path = std::env::var("ZK_RESERVE_STATE").map(std::path::PathBuf::from).unwrap_or_else(|_| store.join("reserves.json"));
		Ok(Arc::new(Self { root, xpub, registry, open: Mutex::new(HashMap::new()), store, helper, log, reserves: Mutex::new(()), reserve_path }))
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

	fn reserve_state(&self) -> Value {
		std::fs::read(&self.reserve_path).ok().and_then(|b| serde_json::from_slice(&b).ok())
			.unwrap_or_else(|| json!({"clock_offset": 0, "reserves": {}}))
	}

	fn save_reserve_state(&self, v: &Value) -> Result<()> {
		let tmp = self.reserve_path.with_extension("json.tmp");
		std::fs::write(&tmp, serde_json::to_vec_pretty(v)?)?;
		std::fs::rename(&tmp, &self.reserve_path)?;
		Ok(())
	}

	/// the co-signer's clock (unix seconds + the dev offset, which only /dev/clock with ZK_RESERVE_DEV_CLOCK=1 moves)
	fn now(&self) -> u64 {
		let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
		(t + self.reserve_state()["clock_offset"].as_i64().unwrap_or(0)) as u64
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
	let ev = key.program.evaluator().to_byte_array();
	let is_reserve = ev == SimplicityBtcZkReserve.info_id();
	ensure!(ev == SimplicityBtcZkBlind.info_id() || is_reserve, "not a blind (zk-blind or zk-reserve tier) program");
	let server = PublicKey::from_slice(&hex::decode(req["server"].as_str().context("server")?)?)?;
	let exit_delta = req["exit_delta"].as_u64().context("exit_delta")? as u16;
	let expiry = req["expiry"].as_u64().context("expiry")? as u32;
	let stage = req["stage"].as_str().context("stage")?.to_string();
	if is_reserve {
		ensure!(RESERVE_STAGES.contains(&stage.as_str()), "a reserve key signs only: own-reserve | vtxo-reserve | cp-reserve");
	} else {
		ensure!(stage == "vtxo" || stage == "checkpoint" || stage == "ownership", "stage: vtxo | checkpoint | ownership");
	}
	let output = req["output"].as_u64().unwrap_or(0) as u32;
	ensure!(output == 0 || (stage == "cp-reserve" && output == 1), "output index: 0, or 1 (the change) for cp-reserve");
	let com = hex32(req["com"].as_str().context("com")?)?;
	let _ = st.secret(&key)?;                                        // identity check before any nonce
	let (now, s_at_commit) = if is_reserve {
		let rs = st.reserve_state();
		let rec = &rs["reserves"][key.public_key()?.to_string()];
		ensure!(rec.is_object(), "unknown reserve: register it first (/v1/reserve/register)");
		(st.now(), rec["S"].as_str().map(str::to_string))
	} else { (0, None) };
	// the ROS guard: one open nonce per (key, stage, output index), Com committed first
	let slot = format!("{}:{stage}:{output}", key.public_key()?);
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
	let s_ret = s_at_commit.clone();
	open.insert(session.clone(), Open { r1, r2, slot, created: Instant::now(), key: key.clone(), server, exit_delta, expiry, stage, com, r_s1, r_s2,
		output, now, s_at_commit });
	st.log(json!({"op": "blind/commit", "session": session}));
	let mut out = json!({"protocol": PROTOCOL, "session": session, "R_S1": hex::encode(r_s1.serialize()), "R_S2": hex::encode(r_s2.serialize()),
		"S": hex::encode(key.program_pubkey()?.serialize())});
	if is_reserve { out["now"] = json!(now); out["window_S"] = json!(s_ret); }
	Ok(out)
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
	let is_reserve = RESERVE_STAGES.contains(&o.stage.as_str());
	let jkey = o.key.public_key()?.to_string();
	let mut reserve_fields = Value::Null;
	let mut reserve_cmr: Option<Vec<u8>> = None;
	let mut advance: Option<(String, String)> = None;
	if is_reserve {
		let rs = st.reserve_state();
		let rec = rs["reserves"][&jkey].clone();
		ensure!(rec.is_object(), "unknown reserve");
		let cmr_name = match o.stage.as_str() { "own-reserve" => "own", "vtxo-reserve" => "vtxo", _ => "cp" };
		reserve_cmr = Some(hex32(rec["cmrs"][cmr_name].as_str().context("reserve cmr")?)?.to_vec());
		if o.stage != "own-reserve" {
			let c_pol = hex32(rec["C"].as_str().context("C")?)?;
			let (lc, t, ac, path) = reserve_checks(&rec, &c_pol, req, o.now)?;   // OS core, natively: refuse before the engine
			let s_old = o.s_at_commit.clone().context("S at commit")?;
			let s_new = if o.stage == "vtxo-reserve" {
				ensure!(!rec["ac_used"].as_array().map(|a| a.iter().any(|v| v.as_str() == Some(&hex::encode(ac)))).unwrap_or(false),
					"this authorisation (Ac) was already spent by an earlier melt");
				let sn = hex::encode(hex32(req["S_new"].as_str().context("S_new")?)?);
				advance = Some((sn.clone(), hex::encode(ac)));
				sn
			} else { s_old.clone() };
			reserve_fields = json!({"S_old": s_old, "S_new": s_new, "Lc": hex::encode(lc), "Ac": hex::encode(ac), "now": o.now,
				"path": path, "output": o.output, "t": t});
		}
	}
	// the OS core builds the blind view itself (public math in the helper; no secrets leave this process)
	let q = json!({"reserve": reserve_fields,"U": hex::encode(o.key.user_pubkey.serialize()), "S": hex::encode(o.key.program_pubkey()?.serialize()),
		"A": hex::encode(o.server.serialize()), "exit_delta": o.exit_delta, "expiry": o.expiry, "stage": o.stage,
		"c": hex::encode(c), "R_S1": hex::encode(o.r_s1.serialize()), "R_S2": hex::encode(o.r_s2.serialize()),
		"com": hex::encode(o.com), "sigma": sigma});
	let out = std::process::Command::new("python3").arg(&st.helper).arg(q.to_string()).output()?;
	ensure!(out.status.success(), "blind view helper: {}", String::from_utf8_lossy(&out.stderr));
	let v: Value = serde_json::from_slice(&out.stdout)?;
	let tx = hex::decode(v["tx"].as_str().context("view tx")?)?;
	ensure!(blind_view_spk(&tx).is_some() || (is_reserve && crate::zk_engine::reserve_view_spk(&tx).is_some()), "helper did not build a blind view");
	let b_s = hex32(v["b_S"].as_str().context("b_S")?)?;
	let h = tagged("SimplicityOS/blind-noncecoef", &[&o.r_s1.serialize(), &o.r_s2.serialize(), &o.com]);
	ensure!(b_s == h, "b_S mismatch between the OS core and the view helper");
	// spends: the coin's own program (its policy verifier); the ownership attestation: this co-signer's
	// ownership verifier (ZK_BLIND_OWN_CMR), the same for every blind coin (it checks the message domain only)
	let cmr = if let Some(c) = reserve_cmr { c } else if o.stage == "ownership" {
		hex32(&std::env::var("ZK_BLIND_OWN_CMR").context("ZK_BLIND_OWN_CMR is not set")?)?.to_vec()
	} else { o.key.program.program().to_vec() };
	let program = ProgramCommitment::new(engine_api::EngineId(o.key.program.evaluator().to_byte_array()), cmr, o.key.program.parameters().to_vec())
		.map_err(|e| anyhow!("{e}"))?;
	let view = ArkView::new(ViewKind::Native, tx, 0, vec![engine_api::Prevout::new(0, vec![])], [0u8; 32]);
	let engine = st.registry.get(&program.engine).context("zk-blind/zk-reserve engine not in this registry")?;
	let verdict = engine.evaluate(&program, &view, &envelope);
	let accepted = matches!(&verdict, Ok(v) if v.decision == Decision::Accept);
	st.log(json!({"op": "blind/sign", "session": session, "view_outputs_hash": v["outputs_hash"], "accepted": accepted,
		"verdict": format!("{verdict:?}")}));
	ensure!(accepted, "proof refused: no partial signature ({verdict:?})");
	// s = r1 + b_S r2 + c x  (mod n)
	let t1 = o.r2.mul_tweak(&scalar(b_s)?)?;
	let t2 = x.mul_tweak(&scalar(c)?)?;
	let s = o.r1.add_tweak(&Scalar::from(t1))?.add_tweak(&Scalar::from(t2))?;
	// S advances only when the VTXO -> checkpoint stage is signed (before the partial leaves)
	if let Some((s_new, ac)) = advance {
		let _g = st.reserves.lock().unwrap();
		let mut rs = st.reserve_state();
		let rec = &mut rs["reserves"][&jkey];
		ensure!(rec["S"].as_str() == o.s_at_commit.as_deref(), "the window state moved while this session was open");
		rec["S"] = json!(s_new);
		if !rec["ac_used"].is_array() { rec["ac_used"] = json!([]); }
		rec["ac_used"].as_array_mut().unwrap().push(json!(ac));
		st.save_reserve_state(&rs)?;
		st.log(json!({"op": "reserve/advance", "session": session}));
	}
	Ok(json!({"protocol": PROTOCOL, "s": hex::encode(s.secret_bytes())}))
}

impl SimplicityBtcZkBlind {
	pub fn info_id(&self) -> [u8; 32] { engine_api::Engine::info(self).id.0 }
}
impl SimplicityBtcZkReserve {
	pub fn info_id(&self) -> [u8; 32] { engine_api::Engine::info(self).id.0 }
}

fn bip340_ok(xonly_hex: &str, msg: [u8; 32], sig_hex: &str) -> bool {
	use bitcoin::secp256k1::{schnorr::Signature, Message, XOnlyPublicKey};
	let (Ok(k), Ok(sb)) = (hex::decode(xonly_hex), hex::decode(sig_hex)) else { return false };
	let (Ok(k), Ok(sig)) = (XOnlyPublicKey::from_slice(&k), Signature::from_slice(&sb)) else { return false };
	Secp256k1::verification_only().verify_schnorr(&sig, &Message::from_digest(msg), &k).is_ok()
}

/// The OS core's native checks (integration-mint/cosignerd.py): Q (path 0, melt) or Op (path 1, sweep) signed Ac;
/// L signed (C, Lc, t); t is within FRESH_S of the co-signer's own clock at commit. -> (Lc, t, Ac, path)
fn reserve_checks(rec: &Value, c_pol: &[u8; 32], req: &Value, now: u64) -> Result<([u8; 32], u64, [u8; 32], u8)> {
	let r = &req["rec"]; let a = &req["auth"];
	let lc = hex32(r["Lc"].as_str().context("rec.Lc")?)?;
	let t = r["t"].as_u64().context("rec.t")?;
	let ac = hex32(a["Ac"].as_str().context("auth.Ac")?)?;
	let path = a["path"].as_u64().context("auth.path")? as u8;
	let ax = match path { 0 => rec["Q_x"].as_str(), 1 => rec["Op_x"].as_str(), _ => None }.context("auth.path: 0 (melt) | 1 (sweep)")?;
	ensure!(bip340_ok(ax, tagged(AUTH_TAG, &[c_pol, &[path], &ac]), a["sig"].as_str().unwrap_or("")),
		"os-core: no valid {} signature on the authorisation", if path == 0 { "quote (Q)" } else { "operator (Op)" });
	ensure!(bip340_ok(rec["L_x"].as_str().context("L_x")?, tagged(LIAB_TAG, &[c_pol, &lc, &t.to_le_bytes()]), r["sig"].as_str().unwrap_or("")),
		"os-core: L's signature on the liabilities commitment does not verify");
	ensure!(t <= now && now - t <= FRESH_S, "os-core: L's record is {} s old (limit {FRESH_S} s)", now as i64 - t as i64);
	Ok((lc, t, ac, path))
}

/// POST /v1/reserve/register {protocol, key: ProgramKey, C, S0, L_x, Q_x, Op_x, recovery_spk, cmrs: {own, vtxo, cp}}
/// The key must be a zk-reserve program of this co-signer whose program commits to the three verifiers
/// (program = SHA256(cmr_own || cmr_vtxo || cmr_cp)) and whose parameters are the recovery script.
fn register_inner(st: &BlindState, req: &Value) -> Result<Value> {
	ensure!(req["protocol"] == PROTOCOL, "unsupported protocol");
	let key: ProgramKey = serde_json::from_value(req["key"].clone()).context("key")?;
	ensure!(key.root == st.xpub, "wrong attested program root");
	ensure!(key.program.evaluator().to_byte_array() == SimplicityBtcZkReserve.info_id(), "not a zk-reserve program");
	let _ = st.secret(&key)?;
	let cm = |n: &str| -> Result<[u8; 32]> { hex32(req["cmrs"][n].as_str().with_context(|| format!("cmrs.{n}"))?) };
	let (own, vtxo, cp) = (cm("own")?, cm("vtxo")?, cm("cp")?);
	let bind = sha256::Hash::hash(&[own, vtxo, cp].concat()).to_byte_array();
	ensure!(key.program.program() == &bind[..], "the program does not commit to these verifiers (want SHA256(own||vtxo||cp))");
	let rspk = hex::decode(req["recovery_spk"].as_str().context("recovery_spk")?)?;
	ensure!(key.program.parameters() == &rspk[..], "the program's parameters are not this recovery script");
	for k in ["L_x", "Q_x", "Op_x"] { ensure!(hex32(req[k].as_str().context(k)?).is_ok(), "{k}: 32-byte x-only key"); }
	let c = hex32(req["C"].as_str().context("C")?)?; let s0 = hex32(req["S0"].as_str().context("S0")?)?;
	let jkey = key.public_key()?.to_string();
	let _g = st.reserves.lock().unwrap();
	let mut rs = st.reserve_state();
	ensure!(rs["reserves"][&jkey].is_null() || std::env::var("ZK_RESERVE_DEV_RESET").as_deref() == Ok("1"),
		"reserve already registered (its window state is never reset)");
	if !rs["reserves"].is_object() { rs["reserves"] = json!({}); }
	rs["reserves"][&jkey] = json!({"C": hex::encode(c), "S": hex::encode(s0), "L_x": req["L_x"], "Q_x": req["Q_x"], "Op_x": req["Op_x"],
		"recovery_spk": hex::encode(&rspk), "cmrs": {"own": hex::encode(own), "vtxo": hex::encode(vtxo), "cp": hex::encode(cp)},
		"ac_used": [], "registered": st.now()});
	st.save_reserve_state(&rs)?;
	st.log(json!({"op": "reserve/register", "key": jkey}));
	Ok(json!({"protocol": PROTOCOL, "registered": jkey, "S": hex::encode(s0), "now": st.now()}))
}

async fn register(State(st): State<Arc<BlindState>>, Json(req): Json<Value>) -> Response {
	match tokio::task::spawn_blocking(move || register_inner(&st, &req)).await {
		Ok(Ok(v)) => Json(v).into_response(),
		Ok(Err(e)) => err(StatusCode::FORBIDDEN, format!("{e:#}")),
		Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
	}
}

/// POST /v1/reserve/info {key: <joint key hex>} -> {S, now, cmrs}
async fn reserve_info(State(st): State<Arc<BlindState>>, Json(req): Json<Value>) -> Response {
	let k = req["key"].as_str().unwrap_or("").to_string();
	let rs = st.reserve_state();
	let r = &rs["reserves"][&k];
	if r.is_null() { return err(StatusCode::NOT_FOUND, "unknown reserve".into()); }
	Json(json!({"protocol": PROTOCOL, "S": r["S"], "cmrs": r["cmrs"], "now": st.now()})).into_response()
}

/// POST /dev/clock {advance}: only with ZK_RESERVE_DEV_CLOCK=1 (M1's synthetic times)
async fn dev_clock(State(st): State<Arc<BlindState>>, Json(req): Json<Value>) -> Response {
	if std::env::var("ZK_RESERVE_DEV_CLOCK").as_deref() != Ok("1") { return err(StatusCode::NOT_FOUND, "no route".into()); }
	let _g = st.reserves.lock().unwrap();
	let mut rs = st.reserve_state();
	rs["clock_offset"] = json!(rs["clock_offset"].as_i64().unwrap_or(0) + req["advance"].as_i64().unwrap_or(0));
	if let Err(e) = st.save_reserve_state(&rs) { return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()); }
	drop(_g);
	Json(json!({"now": st.now()})).into_response()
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
		.route("/v1/reserve/register", post(register))
		.route("/v1/reserve/info", post(reserve_info))
		.route("/dev/clock", post(dev_clock))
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
