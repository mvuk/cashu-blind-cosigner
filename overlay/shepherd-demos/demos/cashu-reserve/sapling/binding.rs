// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! sapling-oracle binding for `cashu-reserve` (cashu-simplicityos): the
//! reserve's RECUR velocity state, the melt quote key Q, the operator's sweep
//! to the cold vault under L's liabilities record. The vectors are the
//! SimplicityOS program's 15 (`sapling/extra-vectors.json`).

use crate::*;

pub struct CashuReserve;

pub const WASM: &[u8] = include_bytes!("cashu-reserve.wasm");

const MELT: &str = "CashuReserve/melt/v1";
const SWEEP: &str = "CashuReserve/sweep/v1";
const LIAB: &str = "CashuReserve/liabilities/v1";

/// The pre-signed recovery destination: the treasury's L1 key.
fn treasury(fx: &Fixtures) -> Result<ScriptBuf> { fx.l1("treasury") }

fn policy(fx: &Fixtures) -> Result<Vec<u8>> {
	let mut q = fx.h32("mint_id")?.to_vec();
	for k in ["Q", "Op", "L", "K"] { q.extend_from_slice(&fx.x(k)?); }
	for k in ["melt_cap", "velocity_cap", "window_len", "liab_max_age"] { q.extend_from_slice(&fx.u64(k)?.to_le_bytes()); }
	lp(&mut q, fx.ark("ColdVault")?.as_bytes());
	Ok(q)
}

fn params(fx: &Fixtures, spent: u64, start: u64) -> Result<Vec<u8>> {
	let mut p = recur_header(WASM, &recovery_one(&treasury(fx)?), fx);
	lp(&mut p, &policy(fx)?);
	p.extend_from_slice(&spent.to_le_bytes());
	p.extend_from_slice(&start.to_le_bytes());
	Ok(p)
}

fn state_of(s: &str) -> Result<(u64, u64)> {
	let (mut a, mut b) = (0u64, 0u64);
	for kv in s.split(',') {
		match kv.split_once('=') {
			Some(("s", x)) => a = x.parse()?,
			Some(("w", x)) => b = x.parse()?,
			_ => bail!("bad state {s}"),
		}
	}
	Ok((a, b))
}

impl CashuReserve {
	/// sha256 of the view a signer signed: this vector's outputs, with
	/// `fields.signed_to` / `fields.signed_value` replacing the payout
	/// (the replay vectors).
	fn signed_view(&self, ctx: &Ctx, v: &Value, e: &Value) -> Result<[u8; 32]> {
		let mut outs = v["tx"]["outputs"].as_array().cloned().unwrap_or_default();
		if let Some(to) = e["fields"]["signed_to"].as_str() { outs[0]["to"] = json!(to); }
		if let Some(x) = e["fields"]["signed_value"].as_u64() { outs[0]["value"] = json!(x); }
		Ok(shab(&ctx.view_bytes(ctx.ark_txouts(self, &outs)?)?))
	}
}

impl Demo for CashuReserve {
	fn id(&self) -> &'static str { "cashu-reserve" }
	fn default_funding(&self, _fx: &Fixtures) -> Result<u64> { Ok(1_000_000) }

	/// The program's state is in its parameters (its key), so the coin is the
	/// one under the state it really carries (`funding.params`). A replay
	/// that claims an older state (`funding.witness_params`, CR-15) has no
	/// witness field to put it in: it can only name the old successor.
	fn bindings(&self, fx: &Fixtures, v: &Value) -> Result<Vec<Binding>> {
		let vp = vector_params(fx, v);
		let (s, w) = (vp["spent_in_window"].as_u64().context("spent_in_window")?, vp["window_start"].as_u64().context("window_start")?);
		Ok(vec![Binding::new(format!("state(s={s},w={w})"), solo_variants(json!({})), WASM, params(fx, s, w)?, treasury(fx)?)])
	}

	fn dest(&self, ctx: &Ctx, to: &str) -> Result<Dest> {
		let fx = ctx.fx;
		if let Some(st) = to.strip_prefix("self(").and_then(|r| r.strip_suffix(')')) {
			let (s, w) = state_of(st)?;
			return Ok(Dest::Ark(solo_key_for(WASM, params(fx, s, w)?, recovery_one(&treasury(fx)?))?.policy()?));
		}
		match to {
			"l1:treasury" => Ok(Dest::L1(treasury(fx)?)),
			_ => default_dest(ctx, to),
		}
	}

	fn witness(&self, ctx: &Ctx, v: &Value) -> Result<Vec<u8>> {
		let fx = ctx.fx;
		let mint = fx.h32("mint_id")?;
		let path = v["path"].as_str().unwrap_or("");
		let mut w = head(match path { "melt" => 1, "sweep" => 2, "renew" => 5, p => bail!("NA: path {p} has no witness") });
		if path == "renew" { return Ok(w); }
		w.extend(clock_required(fx, v)?);
		let party = ev_of(v, "party_sig");
		match path {
			"melt" => {
				let qid = party.as_ref().and_then(|e| e["fields"]["quote_id"].as_str()).map(|q| shab(q.as_bytes())).unwrap_or([0; 32]);
				w.extend_from_slice(&qid);
				w.extend_from_slice(&match &party {
					Some(e) => sign(&fx.key(e["signer"].as_str().context("signer")?)?, tagged(MELT, &[&mint, &self.signed_view(ctx, v, e)?, &qid])),
					None => [0u8; 64],
				});
			}
			_ => {
				w.extend_from_slice(&match &party {
					Some(e) => sign(&fx.key(e["signer"].as_str().context("signer")?)?, tagged(SWEEP, &[&mint, &self.signed_view(ctx, v, e)?])),
					None => [0u8; 64],
				});
				match ev_of(v, "liabilities") {
					Some(e) => {
						let liab = e["fields"]["liab"].as_u64().context("liab")?;
						let lt = e["fields"]["t"].as_u64().context("t")?;
						w.extend_from_slice(&liab.to_le_bytes());
						w.extend_from_slice(&lt.to_le_bytes());
						w.extend_from_slice(&sign(&fx.key(e["signer"].as_str().context("signer")?)?, tagged(LIAB, &[&mint, &liab.to_le_bytes(), &lt.to_le_bytes()])));
					}
					None => w.extend_from_slice(&[0u8; 80]),
				}
			}
		}
		Ok(w)
	}
}
