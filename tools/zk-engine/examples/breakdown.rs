// Where the time goes in one evaluation (Level 1 artifacts): run from tools/zk-engine.
use ark_bn254::Bn254;
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use std::time::Instant;
use zk_engine::*;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let rj = |p: &str| -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap() };
    let vk = snarkjs::vk(&rj(&a[0])); let proof = snarkjs::proof(&rj(&a[1]));
    let pubv: ark_bn254::Fr = std::str::FromStr::from_str(rj(&a[2])[0].as_str().unwrap()).unwrap();
    let n = 300;
    let time = |name: &str, f: &mut dyn FnMut()| { let t = Instant::now(); for _ in 0..n { f() } println!("{name:32} {:8.1} us", t.elapsed().as_secs_f64() * 1e6 / n as f64); };
    let (mut vc, mut vu, mut pc, mut pu) = (vec![], vec![], vec![], vec![]);
    vk.serialize_with_mode(&mut vc, Compress::Yes).unwrap(); vk.serialize_with_mode(&mut vu, Compress::No).unwrap();
    proof.serialize_with_mode(&mut pc, Compress::Yes).unwrap(); proof.serialize_with_mode(&mut pu, Compress::No).unwrap();
    let pvk = ark_groth16::prepare_verifying_key(&vk);
    time("vk decode compressed+validate", &mut || { VerifyingKey::<Bn254>::deserialize_with_mode(&vc[..], Compress::Yes, Validate::Yes).unwrap(); });
    time("vk decode uncompressed+validate", &mut || { VerifyingKey::<Bn254>::deserialize_with_mode(&vu[..], Compress::No, Validate::Yes).unwrap(); });
    time("prepare vk", &mut || { ark_groth16::prepare_verifying_key(&vk); });
    time("proof decode compressed+validate", &mut || { Proof::<Bn254>::deserialize_with_mode(&pc[..], Compress::Yes, Validate::Yes).unwrap(); });
    time("proof decode uncompressed+valid.", &mut || { Proof::<Bn254>::deserialize_with_mode(&pu[..], Compress::No, Validate::Yes).unwrap(); });
    time("verify_proof (prepared vk)", &mut || { assert!(Groth16::<Bn254>::verify_proof(&pvk, &proof, &[pubv]).unwrap()); });
    println!("sizes: vk {} / {} bytes, proof {} / {} bytes (compressed / uncompressed)", vc.len(), vu.len(), pc.len(), pu.len());
}
