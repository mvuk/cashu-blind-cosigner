// SPDX-License-Identifier: MIT OR Apache-2.0
//! cashu-reserve (cashu-simplicityos): a Cashu mint's reserve as one RECUR
//! coin under the joint key model (docs/RECUR-SIMPLICITY.md), state
//! (melted_in_window, window_start, bal). Forked from custody-policy's
//! `recur` binding.
//!
//! The view the signers sign is the *logical* payment: libsimplicity's
//! outputs_hash of [(x, dest), (bal - x, successor)], recomputed in-program,
//! so the same signatures hold on checkpoint stage 1 and stage 2. Every path
//! needs K's clock record; the window rolls when now >= start + window_len;
//! melted' <= velocity_cap (C2).
//!
//! - melt (C1): the mint's quote key Q signs
//!   tagged('CashuReserve/melt/v1', mint_id || view || sha256(quote_id)), and
//!   x <= melt_cap (R5). The destination is whatever the signed quote names:
//!   a payment the mint never quoted, or a quote replayed to another
//!   destination or amount, has no valid signature.
//! - sweep (C5 + C4): the operator Op signs
//!   tagged('CashuReserve/sweep/v1', mint_id || view); the destination is the
//!   committed cold vault; L's liabilities record
//!   tagged('CashuReserve/liabilities/v1', mint_id || u64le(liab) || u64le(lt))
//!   is fresh (now <= lt + liab_max_age) and the reserve left behind covers it
//!   (liab <= bal - x).
//! - recover: the pre-signed recovery claim, as every RECUR family.

use bitcoin::ScriptBuf;
use serde_json::{json, Value};
use simplicity::Value as SValue;

use crate::fx::{evidence, outputs_hash, sha, tagged, Fx};
use crate::hl::*;
use crate::recur;
use crate::run::{Binding, Demo, Plan};

const TAG: &str = "CashuSimplicityOS/recur/cashu-reserve/v1";
const ORDER: [&str; 2] = ["s", "w"];
const MELT: &str = "CashuReserve/melt/v1";
const SWEEP: &str = "CashuReserve/sweep/v1";
const LIAB: &str = "CashuReserve/liabilities/v1";

fn cur_state(fx: &Fx, v: &Value) -> [u64; 3] {
	let fp = &v["funding"]["params"];
	[fp["spent_in_window"].as_u64().unwrap_or_else(|| fx.u("spent_in_window")),
		fp["window_start"].as_u64().unwrap_or_else(|| fx.u("window_start")), v["funding"]["value"].as_u64().unwrap_or(0)]
}

pub struct CashuReserve;

impl CashuReserve {
	fn fam(&self, fx: &Fx, b: &Binding) -> Result<recur::Family, String> {
		recur::family(fx, "cashu-reserve", b, TAG, fx.h32("mint_id"))
	}

	fn recur_binding(&self, fx: &Fx) -> Binding {
		let fid = fx.h32("mint_id");
		let mid = format!("const 0x{}", hx(&fid));
		let mut p = Program::new();
		recur::kit(&mut p, fx, TAG, &fid, &["spent", "ws", "bal"]);
		p.wit("t", "2^64").wit("ksig", "2^512").wit("x", "2^64").wit("dsh", "2^256");
		p.wit("ssh", "2^256").wit("vh", "2^256");
		p.wit("qsig", "2^512").wit("qid", "2^256");
		p.wit("osig", "2^512").wit("liab", "2^64").wit("lt", "2^64").wit("lsig", "2^512");
		// the logical view: outputs_hash of [(x, dsh), (rest, successor)]
		p.def(&sub("rest", "bal", "x"));
		// state' (window roll), shared by the successor and the view
		p.def(&format!("roll := comp pair comp comp pair ws {} jet_add_64 drop iden t jet_le_64\n", konst(fx.u("window_len"))));
		p.def("rollm := comp roll rk_mask\n");
		p.def("acc := comp comp pair spent x jet_add_64 drop iden\n");
		p.def("nspent := comp pair rollm pair x acc jet_ch_64\n");
		p.def("nws := comp pair rollm pair t ws jet_ch_64\n");
		p.def(&recur::state_t_def("vw_tn", TAG, &fid, &["nspent".into(), "nws".into(), "rest".into()]));
		p.def("chk_tn := comp comp pair vw_tn comp vw_tn jet_scalar_normalize jet_eq_256 jet_verify\n");
		p.def(&verify("chk_ssh", "ssh", "comp comp pair vw_tn sx rk_keys rk_vspkh", "jet_eq_256"));
		p.def("vw_vals := comp (comp (pair (comp unit jet_sha_256_ctx_8_init) (pair x rest)) jet_sha_256_ctx_8_add_16) jet_sha_256_ctx_8_finalize\n");
		p.def("vw_spks := comp (comp (pair (comp unit jet_sha_256_ctx_8_init) (pair dsh ssh)) jet_sha_256_ctx_8_add_64) jet_sha_256_ctx_8_finalize\n");
		p.def("view := comp (comp (pair (comp unit jet_sha_256_ctx_8_init) (pair vw_vals vw_spks)) jet_sha_256_ctx_8_add_64) jet_sha_256_ctx_8_finalize\n");
		p.def(&verify("chk_vh", "vh", "view", "jet_eq_256"));
		p.def(&clock_check("chk_clock", &fx.xonly("K"), "t", "ksig"));
		p.def(&verify("chk_xpos", &konst(0), "x", "jet_lt_64"));
		p.def(&verify("chk_xbal", "x", "bal", "jet_lt_64"));
		p.def(&verify("chk_cap", "nspent", &konst(fx.u("velocity_cap")), "jet_le_64"));
		// melt: the quote key over the exact logical payment and the quote id
		p.def(&message("qm", MELT, &[(mid.as_str(), "32"), ("vh", "32"), ("qid", "32")]));
		p.def(&sig_check("chk_quote", &fx.xonly("Q"), "qm", "qsig"));
		p.def(&verify("chk_mcap", "x", &konst(fx.u("melt_cap")), "jet_le_64"));
		// sweep: the operator, the cold vault, a fresh liabilities record, the floor
		p.def(&message("om", SWEEP, &[(mid.as_str(), "32"), ("vh", "32")]));
		p.def(&sig_check("chk_op", &fx.xonly("Op"), "om", "osig"));
		p.def(&verify("chk_cold", "dsh", &format!("const 0x{}", hx(&fx.ark_hash("ColdVault"))), "jet_eq_256"));
		p.def(&message("lm", LIAB, &[(mid.as_str(), "32"), ("liab", "8le"), ("lt", "8le")]));
		p.def(&sig_check("chk_liab", &fx.xonly("L"), "lm", "lsig"));
		p.def(&format!("chk_fresh := comp comp pair t comp comp pair lt {} jet_add_64 drop iden jet_le_64 jet_verify\n", konst(fx.u("liab_max_age"))));
		p.def(&verify("chk_floor", "liab", "rest", "jet_le_64"));
		let common = ["chk_tn", "chk_ssh", "chk_vh", "chk_clock", "chk_xpos", "chk_xbal", "chk_cap"];
		let pay = [("x".to_string(), "dsh".to_string()), ("rest".into(), "ssh".into())];
		let mut g1: Vec<&str> = common.to_vec();
		g1.extend(["chk_quote", "chk_mcap"]);
		let mut leaves = recur::transition(&mut p, "melt", TAG, &fid, &g1, &pay, None);
		let mut g2: Vec<&str> = common.to_vec();
		g2.extend(["chk_op", "chk_cold", "chk_liab", "chk_fresh", "chk_floor"]);
		leaves.extend(recur::transition(&mut p, "sweep", TAG, &fid, &g2, &pay, None));
		leaves.push(recur::recover_leaf(&mut p, fx, &sha(recur::l1_spk(fx, "treasury").as_bytes())));
		p.pre = vec!["chk_inputs".into()];
		let l: Vec<(&str, &str)> = leaves.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
		p.paths(&l);
		Binding::new("recur", json!({"state": "ACTIVE", "key_model": "joint", "paths": ["melt", "sweep", "recover"]}), p)
	}

	fn resolve(&self, fx: &Fx, b: &Binding, cur: &[u64], outs: &[Value]) -> Result<Vec<(u64, ScriptBuf)>, String> {
		recur::outputs(fx, &self.fam(fx, b)?, cur, &ORDER, outs, fx.u("checkpoint_expiry") as u16)
	}

	/// The logical payment: the outputs on direct shapes, `tx.logical_outputs` on checkpoint stages.
	fn logical(&self, fx: &Fx, b: &Binding, v: &Value, outs: &[(u64, ScriptBuf)]) -> Result<Vec<(u64, ScriptBuf)>, String> {
		if !v["shape"]["kind"].as_str().unwrap_or("").starts_with("arkoor_checkpoint") {
			return Ok(outs.to_vec());
		}
		let lj = v["tx"]["logical_outputs"].as_array().cloned().ok_or("a checkpoint stage needs tx.logical_outputs")?;
		self.resolve(fx, b, &cur_state(fx, v), &lj)
	}

	/// What a signer saw: the logical payment, with `fields.signed_to` /
	/// `fields.signed_value` replacing the payout (replay vectors).
	fn signed_view(&self, fx: &Fx, e: &Value, logical: &[(u64, ScriptBuf)]) -> Result<[u8; 32], String> {
		let mut l = logical.to_vec();
		if let Some(to) = e["fields"]["signed_to"].as_str() {
			l[0].1 = fx.dest(&json!({"to": to}))?;
		}
		if let Some(val) = e["fields"]["signed_value"].as_u64() {
			l[0].0 = val;
		}
		Ok(outputs_hash(&l))
	}

	fn base_plan(&self, fx: &Fx, b: &Binding, v: &Value, path: &str, logical: &[(u64, ScriptBuf)]) -> Result<Plan, String> {
		let mut cur = cur_state(fx, v);
		if let Some(w) = v["funding"].get("witness_params") {
			cur = [w["spent_in_window"].as_u64().unwrap_or(0), w["window_start"].as_u64().unwrap_or(0), cur[2]];
		}
		let f = self.fam(fx, b)?;
		let (x, dest) = logical.first().cloned().ok_or("no payout")?;
		let (t, ksig) = fx.clock_sig(v).ok_or("no attestor clock record")?;
		Ok(Plan::new(&recur::leaf(b, path, v)?)
			.w("spent", SValue::u64(cur[0])).w("ws", SValue::u64(cur[1])).w("bal", SValue::u64(cur[2]))
			.w("sx", SValue::u256(f.s.x_only_public_key().0.serialize())).w("exp", SValue::u16(fx.u("checkpoint_expiry") as u16))
			.w("t", SValue::u64(t)).w("ksig", SValue::u512(ksig))
			.w("x", SValue::u64(x)).w("dsh", SValue::u256(sha(dest.as_bytes())))
			.w("vh", SValue::u256(outputs_hash(logical)))
			.w("ssh", SValue::u256(logical.get(1).map(|o| sha(o.1.as_bytes())).unwrap_or([0; 32]))))
	}

	fn melt_plan(&self, fx: &Fx, b: &Binding, v: &Value, outs: &[(u64, ScriptBuf)]) -> Result<Plan, String> {
		let logical = self.logical(fx, b, v, outs)?;
		let mid = fx.h32("mint_id");
		let (qsig, qid) = match evidence(v, "party_sig") {
			Some(e) => {
				let qid = e["fields"]["quote_id"].as_str().map(|q| sha(q.as_bytes())).unwrap_or([0; 32]);
				let who = e["signer"].as_str().ok_or("party_sig without signer")?;
				(fx.sign(who, tagged(MELT, &[&mid, &self.signed_view(fx, e, &logical)?, &qid])), qid)
			}
			None => ([0; 64], [0; 32]),
		};
		Ok(self.base_plan(fx, b, v, "melt", &logical)?.w("qsig", SValue::u512(qsig)).w("qid", SValue::u256(qid)))
	}

	fn sweep_plan(&self, fx: &Fx, b: &Binding, v: &Value, outs: &[(u64, ScriptBuf)]) -> Result<Plan, String> {
		let logical = self.logical(fx, b, v, outs)?;
		let mid = fx.h32("mint_id");
		let osig = match evidence(v, "party_sig") {
			Some(e) => fx.sign(e["signer"].as_str().ok_or("party_sig without signer")?, tagged(SWEEP, &[&mid, &self.signed_view(fx, e, &logical)?])),
			None => [0; 64],
		};
		let (liab, lt, lsig) = match evidence(v, "liabilities") {
			Some(e) => {
				let liab = e["fields"]["liab"].as_u64().ok_or("liabilities.fields.liab")?;
				let lt = e["fields"]["t"].as_u64().ok_or("liabilities.fields.t")?;
				let who = e["signer"].as_str().ok_or("liabilities without signer")?;
				(liab, lt, fx.sign(who, tagged(LIAB, &[&mid, &liab.to_le_bytes(), &lt.to_le_bytes()])))
			}
			None => (0, 0, [0; 64]),
		};
		Ok(self.base_plan(fx, b, v, "sweep", &logical)?
			.w("osig", SValue::u512(osig)).w("liab", SValue::u64(liab)).w("lt", SValue::u64(lt)).w("lsig", SValue::u512(lsig)))
	}
}

impl recur::RecurDemo for CashuReserve {
	fn family_of(&self, fx: &Fx, b: &Binding) -> Result<recur::Family, String> {
		self.fam(fx, b)
	}
	fn order(&self) -> Vec<&'static str> {
		ORDER.to_vec()
	}
}

impl Demo for CashuReserve {
	fn id(&self) -> &'static str {
		"cashu-reserve"
	}
	fn aliases(&self) -> Vec<(&'static str, &'static str)> {
		vec![("vault:cold", "ark:ColdVault")]
	}
	fn bindings(&self, fx: &Fx) -> Vec<Binding> {
		vec![self.recur_binding(fx)]
	}
	fn runs_stages(&self) -> bool {
		true
	}
	fn extra_vectors(&self) -> Vec<Value> {
		let w = 1_800_000_000u64;
		let clock = |t: u64| json!({"kind": "clock_attestation", "signer": "K", "message": "clock", "fields": {"t": t}});
		let quote = |who: &str, extra: Value| {
			let mut f = json!({"quote_id": "melt-quote-1"});
			if let Some(o) = extra.as_object() {
				for (k, x) in o {
					f[k] = x.clone();
				}
			}
			json!({"kind": "party_sig", "signer": who, "message": "melt", "fields": f})
		};
		let liab = |l: u64, t: u64| json!({"kind": "liabilities", "signer": "L", "message": "liabilities", "fields": {"liab": l, "t": t}});
		let v = |id: &str, title: &str, path: &str, fund: (u64, u64, u64), outs: Value, ev: Vec<Value>, t: u64, expect: &str| json!({
			"id": id, "title": title, "state": "ACTIVE", "path": path, "level": "normative", "shape": {"kind": "arkoor_direct"},
			"funding": {"value": fund.2, "params": {"spent_in_window": fund.0, "window_start": fund.1}},
			"tx": {"outputs": outs}, "evidence": ev,
			"context": {"clock": {"now": t, "source": "attestor:K"}},
			"expect": {"verdict": expect}, "tags": ["recur", "cashu"], "provenance": "cashu-simplicityos"});
		let t1 = w + 600;
		let m = |x: u64, to: &str, s: u64, ws: u64, bal: u64| json!([{"value": x, "to": to}, {"value": bal - x, "to": format!("self(s={s},w={ws})")}]);
		let mut r = vec![
			v("CR-01", "melt 150k to D1 under a signed quote", "melt", (0, w, 1_000_000),
				m(150_000, "ark:D1", 150_000, w, 1_000_000), vec![quote("Q", json!({})), clock(t1)], t1, "accept"),
			v("CR-02", "drain: pay EVIL with no quote signature", "melt", (0, w, 1_000_000),
				m(150_000, "ark:EVIL", 150_000, w, 1_000_000), vec![clock(t1)], t1, "refuse"),
			v("CR-03", "a quote signed for D1 replayed to pay EVIL", "melt", (0, w, 1_000_000),
				m(150_000, "ark:EVIL", 150_000, w, 1_000_000), vec![quote("Q", json!({"signed_to": "ark:D1"})), clock(t1)], t1, "refuse"),
			v("CR-04", "a quote for 100k used to pay 150k", "melt", (0, w, 1_000_000),
				m(150_000, "ark:D1", 150_000, w, 1_000_000), vec![quote("Q", json!({"signed_value": 100_000})), clock(t1)], t1, "refuse"),
			v("CR-05", "melt 250k: above the 200k per-melt cap, even with a quote", "melt", (0, w, 1_000_000),
				m(250_000, "ark:D1", 250_000, w, 1_000_000), vec![quote("Q", json!({})), clock(t1)], t1, "refuse"),
			v("CR-06", "velocity: 200k already melted this window, 150k more exceeds 300k", "melt", (200_000, w, 850_000),
				m(150_000, "ark:D2", 350_000, w, 850_000), vec![quote("Q", json!({})), clock(t1)], t1, "refuse"),
			v("CR-07", "the window rolled: the same 150k is allowed", "melt", (200_000, w, 850_000),
				m(150_000, "ark:D2", 150_000, w + 3_700, 850_000), vec![quote("Q", json!({})), clock(w + 3_700)], w + 3_700, "accept"),
			v("CR-08", "change claims the counter was not advanced", "melt", (0, w, 1_000_000),
				m(150_000, "ark:D1", 0, w, 1_000_000), vec![quote("Q", json!({})), clock(t1)], t1, "refuse"),
			v("CR-09", "change to EVIL instead of the reserve", "melt", (0, w, 1_000_000),
				json!([{"value": 150_000, "to": "ark:D1"}, {"value": 850_000, "to": "ark:EVIL"}]), vec![quote("Q", json!({})), clock(t1)], t1, "refuse"),
			v("CR-10", "a melt signed by the operator, not the quote key", "melt", (0, w, 1_000_000),
				m(150_000, "ark:D1", 150_000, w, 1_000_000), vec![quote("Op", json!({})), clock(t1)], t1, "refuse"),
			v("CR-11", "sweep 300k to the cold vault, 600k liabilities, 700k left", "sweep", (0, w, 1_000_000),
				m(300_000, "ark:ColdVault", 300_000, w, 1_000_000), vec![quote("Op", json!({})), liab(600_000, t1 - 60), clock(t1)], t1, "accept"),
			v("CR-12", "sweep below the floor: 800k liabilities, 700k left", "sweep", (0, w, 1_000_000),
				m(300_000, "ark:ColdVault", 300_000, w, 1_000_000), vec![quote("Op", json!({})), liab(800_000, t1 - 60), clock(t1)], t1, "refuse"),
			v("CR-13", "sweep to EVIL", "sweep", (0, w, 1_000_000),
				m(300_000, "ark:EVIL", 300_000, w, 1_000_000), vec![quote("Op", json!({})), liab(600_000, t1 - 60), clock(t1)], t1, "refuse"),
			v("CR-14", "sweep on a stale liabilities record (700 s old, max 600)", "sweep", (0, w, 1_000_000),
				m(300_000, "ark:ColdVault", 300_000, w, 1_000_000), vec![quote("Op", json!({})), liab(600_000, t1 - 700), clock(t1)], t1, "refuse"),
		];
		let mut x = v("CR-15", "replay: spend the melted=150k coin claiming its old state melted=0", "melt", (150_000, w, 850_000),
			m(150_000, "ark:D2", 150_000, w, 850_000), vec![quote("Q", json!({})), clock(t1)], t1, "refuse");
		x["funding"]["witness_params"] = json!({"spent_in_window": 0, "window_start": w});
		r.push(x);
		r
	}
	fn emit_custom(&self, req: &Value) -> Option<Result<Value, String>> {
		req.get("recur")?;
		Some(recur::emit(self, req))
	}
	fn outputs_for(&self, fx: &Fx, b: &Binding, v: &Value, outs: &[Value]) -> Option<Result<Vec<(u64, ScriptBuf)>, String>> {
		Some(self.resolve(fx, b, &cur_state(fx, v), outs))
	}
	fn view_for(&self, fx: &Fx, b: &Binding, v: &Value, outs: &[(u64, ScriptBuf)]) -> Option<shepherd_simplicityos::engine_api::ArkView> {
		let f = self.fam(fx, b).ok()?;
		Some(recur::view(&f, &cur_state(fx, v), v, outs, fx.u("checkpoint_expiry") as u16))
	}
	fn plan(&self, fx: &Fx, b: &Binding, v: &Value, outs: &[(u64, ScriptBuf)]) -> Result<Plan, String> {
		match v["path"].as_str().unwrap_or("") {
			"melt" => self.melt_plan(fx, b, v, outs),
			"sweep" => self.sweep_plan(fx, b, v, outs),
			"recover" => Ok(Plan::new("recover")),
			p => Err(format!("path {p} has no program path")),
		}
	}
}
