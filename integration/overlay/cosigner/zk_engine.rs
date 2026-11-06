// SPDX-License-Identifier: MIT OR Apache-2.0
//! simplicityos-zk: the 🌸 engine with a ZK cost tier (integration overlay).
//!
//! Same libsimplicity C Bitcoin application, same jets, same environment
//! mapping as shepherd-simplicityos' `SimplicityBtc` (it calls the same
//! `simplicity_ark::btc` glue at the same rev). Only the static cost ceiling
//! differs: 60,000 WU instead of 40,000 WU, enough for a Groth16 verifier
//! (48,956,200 mWU measured). Because the ceiling is part of what a program
//! key commits to, this is a separate engine id: every existing program key
//! (under `5040a12d…`) keeps the 40,000 WU engine and behaves exactly as
//! before; only programs that commit to this id get the ZK tier.
//!
//! Instrumentation (regtest only): with `ZK_VIEW_DUMP=<dir>` set, every
//! evaluation appends one JSON line to `<dir>/views.jsonl` with the view the
//! engine judged (tx, input index, prevouts, kind), the witness digest and the
//! verdict. Engines are meant to do no I/O; this exists so the integration can
//! show exactly which transaction a proof had to be bound to.

use std::io::Write;
use std::time::Instant;

use bitcoin::hashes::{sha256, Hash};
use engine_api::{expect_engine, ArkView, CostModel, Engine, EngineError, EngineId, EngineInfo, ProgramCommitment, Verdict, INTERFACE};
use simplicity_ark::btc;

pub const ZK_ENGINE_TAG: &[u8] = b"SimplicityOS/Engine/v1-simplicity-btc/zk-tier";
pub const ZK_ENGINE_DESCRIPTION: &[u8] =
	b"libsimplicity C @3f0bb69 Bitcoin application (alloc hooks, ECMULT window 8); jets=Bitcoin; env=raw tx + prevouts, tap env {0xbe, internal key, script_cmr=CMR, no path}; cost tier zk: static ceiling 60000 WU";
/// The ZK tier's static ceiling, in milliweight.
pub const ZK_CEILING_MWU: u64 = 60_000_000;

#[derive(Clone, Copy, Debug, Default)]
pub struct SimplicityBtcZk;

fn cmr_of(program: &ProgramCommitment) -> Result<[u8; 32], EngineError> {
	program.program.as_slice().try_into().map_err(|_| EngineError::Malformed(format!(
		"a Simplicity program commitment is a 32-byte CMR, got {} bytes", program.program.len())))
}

fn map(e: simplicity_ark::Error, cost: u64) -> Result<Verdict, EngineError> {
	use simplicity_ark::Error;
	match e {
		e @ (Error::Rejected(_) | Error::CmrMismatch { .. }) => Ok(Verdict::refuse(e.to_string(), cost)),
		Error::OverBudget(_) => Err(EngineError::OverBudget { bound: cost, ceiling: ZK_CEILING_MWU }),
		Error::Malformed(m) => Err(EngineError::Malformed(m)),
	}
}

fn dump(view: &ArkView, witness: &[u8], cmr: &[u8; 32], out: &Result<Verdict, EngineError>, ms: f64) {
	let Ok(dir) = std::env::var("ZK_VIEW_DUMP") else { return };
	let _ = std::fs::create_dir_all(&dir);
	let line = serde_json::json!({
		"engine": "simplicity-btc-zk",
		"cmr": hex::encode(cmr),
		"kind": format!("{:?}", view.kind),
		"tx_hex": hex::encode(&view.tx),
		"input_index": view.input_index,
		"prevouts": view.prevouts.iter().map(|p| serde_json::json!([p.value, hex::encode(&p.script_pubkey)])).collect::<Vec<_>>(),
		"internal_key": hex::encode(view.internal_key),
		"message": view.message.map(hex::encode),
		"witness_bytes": witness.len(),
		"witness_sha256": sha256::Hash::hash(witness).to_string(),
		"verdict": match out {
			Ok(v) if v.is_accept() => serde_json::json!({"accept": true, "cost_mwu": v.cost}),
			Ok(v) => serde_json::json!({"accept": false, "refuse": format!("{:?}", v.decision), "cost_mwu": v.cost}),
			Err(e) => serde_json::json!({"accept": false, "error": e.to_string()}),
		},
		"ms": ms,
	});
	if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{dir}/views.jsonl")) {
		let _ = writeln!(f, "{line}");
	}
}

impl Engine for SimplicityBtcZk {
	fn info(&self) -> EngineInfo {
		EngineInfo {
			id: EngineId::tagged(ZK_ENGINE_TAG, ZK_ENGINE_DESCRIPTION),
			name: "simplicity-btc-zk",
			version: "simplicityos-zk integration overlay; shepherd-simplicityos f4ce5a9 simplicity-ark btc; libsimplicity C 3f0bb69",
			interface: INTERFACE,
			cost: CostModel::StaticBound { unit: "milliweight", ceiling: ZK_CEILING_MWU },
		}
	}

	fn static_cost_bound(&self, program: &ProgramCommitment, witness: &[u8]) -> Result<Option<u64>, EngineError> {
		expect_engine(self, program)?;
		match btc::cost_bound_btc(&cmr_of(program)?, witness) {
			Ok(c) => Ok(Some(c)),
			Err(simplicity_ark::Error::Rejected(_) | simplicity_ark::Error::CmrMismatch { .. }) => Ok(None),
			Err(simplicity_ark::Error::OverBudget(_)) => Err(EngineError::OverBudget { bound: u64::MAX, ceiling: ZK_CEILING_MWU }),
			Err(simplicity_ark::Error::Malformed(m)) => Err(EngineError::Malformed(m)),
		}
	}

	fn evaluate(&self, program: &ProgramCommitment, view: &ArkView, witness: &[u8]) -> Result<Verdict, EngineError> {
		expect_engine(self, program)?;
		let cmr = cmr_of(program)?;
		let t = Instant::now();
		let out = (|| {
			let cost = match btc::cost_bound_btc(&cmr, witness) {
				Ok(c) if c > ZK_CEILING_MWU => return Err(EngineError::OverBudget { bound: c, ceiling: ZK_CEILING_MWU }),
				Ok(c) => c,
				Err(e) => return map(e, 0),
			};
			let (prog, wit) = simplicity_ark::decode_envelope(witness).map_err(|e| EngineError::Malformed(e.to_string()))?;
			let prevouts: Vec<simplicity_ark::Prevout> = view.prevouts.iter().map(|p| (p.value, p.script_pubkey.clone())).collect();
			let budget_wu = (ZK_CEILING_MWU / 1000) as i64;
			match btc::exec(&cmr, &view.tx, &prevouts, view.input_index, view.internal_key, prog, wit, 0, budget_wu)
				.and_then(btc::verdict)
			{
				Ok(()) => Ok(Verdict::accept(cost)),
				Err(e) => map(e, cost),
			}
		})();
		dump(view, witness, &cmr, &out, t.elapsed().as_secs_f64() * 1000.0);
		out
	}
}
