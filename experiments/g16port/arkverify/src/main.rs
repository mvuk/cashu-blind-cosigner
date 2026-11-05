// Native Groth16 verify of simple-groth16's toy proof (snarkjs JSON) with arkworks, timed.
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use serde_json::Value;
use std::str::FromStr;
fn fq(v: &Value) -> Fq { Fq::from_str(v.as_str().unwrap()).unwrap() }
fn g1(v: &Value) -> G1Affine { let p = G1Affine::new_unchecked(fq(&v[0]), fq(&v[1])); assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()); p }
fn g2(v: &Value) -> G2Affine {
    let p = G2Affine::new_unchecked(Fq2::new(fq(&v[0][0]), fq(&v[0][1])), Fq2::new(fq(&v[1][0]), fq(&v[1][1])));
    assert!(p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()); p }
fn main() {
    let r = |f: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap() };
    let (vk, pr, pb) = (r("verification_key.json"), r("proof.json"), r("public.json"));
    let vk = VerifyingKey::<Bn254> { alpha_g1: g1(&vk["vk_alpha_1"]), beta_g2: g2(&vk["vk_beta_2"]), gamma_g2: g2(&vk["vk_gamma_2"]),
        delta_g2: g2(&vk["vk_delta_2"]), gamma_abc_g1: vk["IC"].as_array().unwrap().iter().map(g1).collect() };
    let pvk: PreparedVerifyingKey<Bn254> = ark_groth16::prepare_verifying_key(&vk);
    let inputs: Vec<Fr> = pb.as_array().unwrap().iter().map(|x| Fr::from_str(x.as_str().unwrap()).unwrap()).collect();
    let t = std::time::Instant::now();
    let proof = Proof::<Bn254> { a: g1(&pr["pi_a"]), b: g2(&pr["pi_b"]), c: g1(&pr["pi_c"]) };
    let decode = t.elapsed();
    let ok = Groth16::<Bn254>::verify_proof(&pvk, &proof, &inputs).unwrap();
    println!("verify={ok} (decode+subgroup checks {:.2?})", decode);
    let mut bad = inputs.clone(); bad[0] += Fr::from(1u64);
    println!("wrong input verify={}", Groth16::<Bn254>::verify_proof(&pvk, &proof, &bad).unwrap());
    let n = 200; let t = std::time::Instant::now();
    for _ in 0..n { let p = Proof::<Bn254> { a: g1(&pr["pi_a"]), b: g2(&pr["pi_b"]), c: g1(&pr["pi_c"]) };
        assert!(Groth16::<Bn254>::verify_proof(&pvk, &p, &inputs).unwrap()); }
    println!("per verify incl. point decode+subgroup checks: {:.3?} (n={n}, 1 thread)", t.elapsed() / n);
}
