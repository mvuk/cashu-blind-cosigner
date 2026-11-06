//! zkengine: CLI around the groth16-bn254 engine cartridge (the engine itself is `zk_engine::Groth16Bn254`).
//!
//!   zkengine id
//!   zkengine encode  <vk.json> <C_hex> <proof.json> <out.wit>            → {commitment, sizes}
//!   zkengine eval    <commitment_hex> <in.wit> <tx.json> [iters]         → verdict + timing
//!   zkengine vectors <vk.json> <C_hex> <proof.json> <tx.json> <other_tx.json> <other_C_hex> [iters]
//!   zkengine jetbody <vk.json> <proof.json> <public.json> [iters]      → the jet body's verdicts + timing
//!
//! tx.json is the repo's format ({"tx": hex, ...}); the view is its consensus bytes.
use ark_bn254::G1Affine;
use ark_ec::AffineRepr;
use serde_json::{json, Value};
use std::time::Instant;
use zk_engine::*;

fn read_json(p: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{p}: {e}"))).unwrap()
}
fn tx_bytes(p: &str) -> Vec<u8> {
    hex::decode(read_json(p)["tx"].as_str().unwrap()).unwrap()
}
fn c32(h: &str) -> [u8; 32] {
    hex::decode(h).unwrap().try_into().unwrap()
}

/// One evaluation, then `iters` timed evaluations without and with the prepared-key cache.
fn run(name: &str, commit: &[u8], view: &[u8], wit: &[u8], iters: u32) -> Value {
    let cold = Groth16Bn254::new(false);
    let t = Instant::now();
    let v = cold.evaluate(commit, view, wit);
    let first_us = t.elapsed().as_secs_f64() * 1e6;
    let (accepted, error, cost) = match &v {
        Ok(Verdict { decision: Decision::Accept, cost }) => (true, String::new(), *cost),
        Ok(Verdict { decision: Decision::Refuse(r), cost }) => (false, r.clone(), *cost),
        Err(e) => (false, e.to_string(), 0),
    };
    let mut out = json!({"vector": name, "accepted": accepted, "error": error, "cost_mwu": cost,
                         "first_ms": first_us / 1e3});
    if iters > 0 {
        let t = Instant::now();
        for _ in 0..iters {
            assert_eq!(cold.evaluate(commit, view, wit).map(|v| v.is_accept()).unwrap_or(false), accepted);
        }
        out["ms_per_eval_uncached"] = json!(t.elapsed().as_secs_f64() * 1e3 / iters as f64);
        let warm = Groth16Bn254::new(true);
        let _ = warm.evaluate(commit, view, wit);
        let t = Instant::now();
        for _ in 0..iters {
            assert_eq!(warm.evaluate(commit, view, wit).map(|v| v.is_accept()).unwrap_or(false), accepted);
        }
        out["ms_per_eval_cached_key"] = json!(t.elapsed().as_secs_f64() * 1e3 / iters as f64);
        out["iters"] = json!(iters);
    }
    out
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("id") => println!("{}", hex::encode(engine_id())),
        Some("encode") => {
            let vk = vk_bytes(&snarkjs::vk(&read_json(&a[1])));
            let c = c32(&a[2]);
            let w = encode_witness(&vk, &c, &proof_bytes(&snarkjs::proof(&read_json(&a[3]))));
            std::fs::write(&a[4], &w).unwrap();
            println!("{}", json!({"engine_id": hex::encode(engine_id()), "commitment": hex::encode(commitment(&vk, &c)),
                                  "vk_bytes": vk.len(), "witness_bytes": w.len()}));
        }
        Some("eval") => {
            let iters = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(0);
            let view = tx_bytes(&a[3]);
            let r = run("eval", &hex::decode(&a[1]).unwrap(), &view, &std::fs::read(&a[2]).unwrap(), iters);
            println!("{r}");
        }
        Some("vectors") => {
            let iters = a.get(7).map(|s| s.parse().unwrap()).unwrap_or(0);
            let vkj = read_json(&a[1]);
            let vk = vk_bytes(&snarkjs::vk(&vkj));
            let c = c32(&a[2]);
            let proof = snarkjs::proof(&read_json(&a[3]));
            let pb = proof_bytes(&proof);
            let (view, other_view) = (tx_bytes(&a[4]), tx_bytes(&a[5]));
            let other_c = c32(&a[6]);
            let commit = commitment(&vk, &c);
            let wit = encode_witness(&vk, &c, &pb);
            let oh = outputs_hash(&tx_outputs(&view).unwrap());
            let mut vs = vec![];
            // valid
            vs.push((run("valid", &commit, &view, &wit, iters), true));
            // the same proof on another transaction (level 1: redirect; level 2: another session's blind view)
            vs.push((run("other_view", &commit, &other_view, &wit, 0), false));
            // tampered proof bytes (a flipped bit in C's x coordinate: usually not a curve point)
            let mut t1 = wit.clone();
            let n = t1.len();
            t1[n - 2] ^= 1;
            vs.push((run("tampered_bits", &commit, &view, &t1, 0), false));
            // tampered proof that still decodes: A + G
            let mut p2 = proof.clone();
            p2.a = (p2.a + G1Affine::generator()).into();
            vs.push((run("tampered_point", &commit, &view, &encode_witness(&vk, &c, &proof_bytes(&p2)), 0), false));
            // wrong C, honestly committed (a program pinned to another policy)
            vs.push((run("wrong_c", &commitment(&vk, &other_c), &view, &encode_witness(&vk, &other_c, &pb), 0), false));
            // wrong C in the witness under the real commitment
            vs.push((run("wrong_c_uncommitted", &commit, &view, &encode_witness(&vk, &other_c, &pb), 0), false));
            // a different verifying key under the real commitment (garbage key)
            let mut vk2 = vk.clone();
            vk2[5] ^= 1;
            vs.push((run("wrong_vk", &commit, &view, &encode_witness(&vk2, &c, &pb), 0), false));
            let ok = vs.iter().all(|(v, e)| v["accepted"] == json!(*e));
            println!("{}", json!({"engine_id": hex::encode(engine_id()), "commitment": hex::encode(commit),
                "outputs_hash": hex::encode(oh), "witness_bytes": wit.len(), "all_as_expected": ok,
                "vectors": vs.into_iter().map(|(v, e)| { let mut v = v; v["expect"] = json!(e); v }).collect::<Vec<_>>()}));
        }
        Some("jetbody") => {
            let iters: u32 = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(200);
            let vk: [u8; 576] = jet::vk_raw(&snarkjs::vk(&read_json(&a[1]))).try_into().unwrap();
            let pr: [u8; 256] = jet::proof_raw(&snarkjs::proof(&read_json(&a[2]))).try_into().unwrap();
            let x: ark_bn254::Fr = std::str::FromStr::from_str(read_json(&a[3])[0].as_str().unwrap()).unwrap();
            use ark_ff::{BigInteger, PrimeField};
            let input: [u8; 32] = x.into_bigint().to_bytes_be().try_into().unwrap();
            let ok = jet::verify(&vk, &pr, &input);
            let mut bad = input;
            bad[31] ^= 1;
            let wrong = jet::verify(&vk, &pr, &bad);
            let mut badpt = pr;
            badpt[63] ^= 1;
            let malformed = jet::verify(&vk, &badpt, &input);
            let t = Instant::now();
            for _ in 0..iters {
                assert_eq!(jet::verify(&vk, &pr, &input), 1);
            }
            let ms = t.elapsed().as_secs_f64() * 1e3 / iters as f64;
            println!("{}", json!({"valid": ok, "wrong_input": wrong, "off_curve": malformed, "ms_per_call": ms, "iters": iters,
                "source_bits": 8 * (576 + 256 + 32), "vk_raw": hex::encode(vk), "proof_raw": hex::encode(pr), "input": hex::encode(input)}));
        }
        _ => {
            eprintln!("usage: zkengine id | encode | eval | vectors (see source header)");
            std::process::exit(2);
        }
    }
}
