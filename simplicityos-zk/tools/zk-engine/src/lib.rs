//! zk-engine: a native engine cartridge for Groth16 over BN254, in the shape of shepherd's `engine-api/1`
//! (`evaluate(commitment, view, witness) -> accept | refuse(reason), cost`), FEASIBILITY.md §1.4 option D.
//!
//! It judges the same statement as the interpreted Simplicity verifier (level 1 / level 2): "this Groth16
//! proof verifies under this verifying key, with its single public input equal to the masked Merkle root
//! [outputs_hash(view), C]", where C is the pinned policy commitment. See SCHEME.md for the byte-exact
//! definitions; they are frozen per engine id.
//!
//! Pure: no I/O, no keys, no clock, no randomness, single-threaded arkworks. The optional prepared-key
//! cache is a deterministic memo of a pure function of the witness bytes (keyed by the commitment, which
//! hashes those bytes), so it cannot change a verdict.

use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

// ---------------------------------------------------------------------------------------------------
// engine-api/1 shapes (mirrored, not imported: shepherd's crate pulls rust-bitcoin; the byte meaning is
// the same, and a shepherd adapter is a thin `impl Engine` over `Groth16Bn254::evaluate`).

/// `engine-api/1` tag for native evaluators, with this engine's suffix.
pub const ENGINE_TAG: &[u8] = b"Sapio/Emulation/Evaluator/Native/v1-groth16-bn254";
/// The description the engine id hashes. It names everything that changes verdicts or commitments.
pub const ENGINE_DESCRIPTION: &[u8] = b"groth16-bn254/1: ark-groth16 =0.5.0 ark-bn254 =0.5.0; \
commitment = SHA256(vk_compressed || C); witness = G16B\\x01 || u32le(len vk) || vk || C || proof_compressed; \
public input = mask253(SHA256(outputs_hash(view) || C)); outputs_hash = libsimplicity bitcoin/env.c";
/// Fixed price per evaluation, in the Simplicity engine's unit (milli weight units). One Groth16 verify
/// is a fixed amount of work (decode + subgroup checks + one 4-pair multi-pairing), so the cost is a
/// constant. Priced at the BIP340 anchor (bip_0340_verify = 49,421 mWU): measured 1.0-1.2 ms per
/// uncached evaluation vs 20.7 us per BIP340 verify on the same machine (x55 => ~2.7M), rounded up to
/// 3,000,000 mWU = 3,000 WU (tools/jet-plan/PLAN.md section 4). The interpreted verifier's bound is 48,958,857.
pub const COST_MWU: u64 = 3_000_000;
/// Witness magic and version.
pub const WITNESS_MAGIC: &[u8; 5] = b"G16B\x01";
/// Groth16 proof, compressed (A in G1, B in G2, C in G1).
pub const PROOF_BYTES: usize = 32 + 64 + 32;
/// Upper bound on the verifying key the witness may carry (engine-api MAX_PROGRAM_BYTES).
pub const MAX_VK_BYTES: usize = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Refuse(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub cost: u64,
}

impl Verdict {
    pub fn is_accept(&self) -> bool {
        self.decision == Decision::Accept
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineError {
    Malformed(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Malformed(e) => write!(f, "malformed request: {e}"),
        }
    }
}

/// BIP340-style tagged hash, as engine-api's `tagged_hash`.
pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(data);
    h.finalize().into()
}

/// The engine id: `tagged_hash(ENGINE_TAG, ENGINE_DESCRIPTION)` (engine-api `EngineId::tagged`).
pub fn engine_id() -> [u8; 32] {
    tagged_hash(ENGINE_TAG, ENGINE_DESCRIPTION)
}

// ---------------------------------------------------------------------------------------------------
// The view: Bitcoin outputs_hash, exactly as libsimplicity bitcoin/env.c computes it

/// Parse the outputs of a consensus-encoded transaction (legacy or segwit serialization).
pub fn tx_outputs(tx: &[u8]) -> Result<Vec<(u64, &[u8])>, EngineError> {
    let bad = |w: &str| EngineError::Malformed(format!("transaction: {w}"));
    let mut p = 0usize;
    let take = |p: &mut usize, n: usize| -> Result<&[u8], EngineError> {
        let end = p.checked_add(n).filter(|e| *e <= tx.len()).ok_or_else(|| bad("truncated"))?;
        let s = &tx[*p..end];
        *p = end;
        Ok(s)
    };
    fn varint(tx: &[u8], p: &mut usize) -> Result<u64, EngineError> {
        let bad = || EngineError::Malformed("transaction: truncated varint".into());
        let b = *tx.get(*p).ok_or_else(bad)?;
        *p += 1;
        let n = match b {
            0xfd => 2,
            0xfe => 4,
            0xff => 8,
            v => return Ok(v as u64),
        };
        let s = tx.get(*p..*p + n).ok_or_else(bad)?;
        *p += n;
        let mut v = 0u64;
        for (i, x) in s.iter().enumerate() {
            v |= (*x as u64) << (8 * i);
        }
        Ok(v)
    }
    take(&mut p, 4)?; // version
    let mut n_in = varint(tx, &mut p)?;
    let segwit = n_in == 0 && tx.get(p) == Some(&1);
    if segwit {
        p += 1;
        n_in = varint(tx, &mut p)?;
    }
    if n_in > 100_000 {
        return Err(bad("too many inputs"));
    }
    for _ in 0..n_in {
        take(&mut p, 36)?;
        let l = varint(tx, &mut p)? as usize;
        take(&mut p, l)?;
        take(&mut p, 4)?;
    }
    let n_out = varint(tx, &mut p)?;
    if n_out > 100_000 {
        return Err(bad("too many outputs"));
    }
    let mut outs = Vec::with_capacity(n_out as usize);
    for _ in 0..n_out {
        let v = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let l = varint(tx, &mut p)? as usize;
        outs.push((v, take(&mut p, l)?));
    }
    if segwit {
        for _ in 0..n_in {
            let items = varint(tx, &mut p)?;
            for _ in 0..items {
                let l = varint(tx, &mut p)? as usize;
                take(&mut p, l)?;
            }
        }
    }
    take(&mut p, 4)?; // lock time
    if p != tx.len() {
        return Err(bad("trailing bytes"));
    }
    Ok(outs)
}

/// `outputs_hash = SHA256(SHA256(value_0 u64be || ...) || SHA256(SHA256(spk_0) || ...))`
/// (libsimplicity bitcoin/env.c: outputValuesHash, outputScriptsHash, outputsHash).
pub fn outputs_hash(outs: &[(u64, &[u8])]) -> [u8; 32] {
    let mut vals = Sha256::new();
    let mut spks = Sha256::new();
    for (v, s) in outs {
        vals.update(v.to_be_bytes());
        spks.update(Sha256::digest(s));
    }
    let mut h = Sha256::new();
    h.update(vals.finalize());
    h.update(spks.finalize());
    h.finalize().into()
}

/// The binding (vendor/simple-groth16/groth/core/binding.py, depth 1): leaf 0 = outputs_hash, leaf 1 = C,
/// root = SHA256(leaf0 || leaf1), public signal = root with its top three bits cleared.
pub fn bound_signal(outputs_hash: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(outputs_hash);
    h.update(c);
    let mut r: [u8; 32] = h.finalize().into();
    r[0] &= 0x1f;
    r
}

// ---------------------------------------------------------------------------------------------------
// Commitment and witness

/// The program commitment: `SHA256(vk_compressed || C)`. This 32-byte value is what goes in
/// `ProgramCommitment.program` (engine = `engine_id()`, parameters empty).
pub fn commitment(vk_bytes: &[u8], c: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(vk_bytes);
    h.update(c);
    h.finalize().into()
}

/// The arkworks compressed encoding of a verifying key (ark-serialize 0.5).
pub fn vk_bytes(vk: &VerifyingKey<Bn254>) -> Vec<u8> {
    let mut v = Vec::new();
    vk.serialize_with_mode(&mut v, Compress::Yes).unwrap();
    v
}

pub fn proof_bytes(p: &Proof<Bn254>) -> Vec<u8> {
    let mut v = Vec::new();
    p.serialize_with_mode(&mut v, Compress::Yes).unwrap();
    v
}

/// `G16B\x01 || u32le(len vk) || vk || C || proof`.
pub fn encode_witness(vk_bytes: &[u8], c: &[u8; 32], proof_bytes: &[u8]) -> Vec<u8> {
    let mut w = WITNESS_MAGIC.to_vec();
    w.extend_from_slice(&(vk_bytes.len() as u32).to_le_bytes());
    w.extend_from_slice(vk_bytes);
    w.extend_from_slice(c);
    w.extend_from_slice(proof_bytes);
    w
}

pub struct Witness<'a> {
    pub vk: &'a [u8],
    pub c: [u8; 32],
    pub proof: &'a [u8],
}

pub fn decode_witness(w: &[u8]) -> Result<Witness<'_>, EngineError> {
    let bad = |e: &str| EngineError::Malformed(format!("witness: {e}"));
    let rest = w.strip_prefix(&WITNESS_MAGIC[..]).ok_or_else(|| bad("magic"))?;
    if rest.len() < 4 {
        return Err(bad("truncated"));
    }
    let n = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    if n > MAX_VK_BYTES || rest.len() != 4 + n + 32 + PROOF_BYTES {
        return Err(bad("length"));
    }
    let vk = &rest[4..4 + n];
    let c = rest[4 + n..4 + n + 32].try_into().unwrap();
    Ok(Witness { vk, c, proof: &rest[4 + n + 32..] })
}

// ---------------------------------------------------------------------------------------------------
// The engine

/// Compressed points, full validation (on curve + prime-order subgroup); exactly one public input.
fn decode_vk(b: &[u8]) -> Result<VerifyingKey<Bn254>, String> {
    let vk = VerifyingKey::<Bn254>::deserialize_with_mode(b, Compress::Yes, Validate::Yes)
        .map_err(|e| format!("verifying key does not decode: {e}"))?;
    if vk.gamma_abc_g1.len() != 2 {
        return Err(format!("verifying key has {} public inputs, the binding needs exactly 1", vk.gamma_abc_g1.len().saturating_sub(1)));
    }
    Ok(vk)
}

fn decode_proof(b: &[u8]) -> Result<Proof<Bn254>, String> {
    Proof::<Bn254>::deserialize_with_mode(b, Compress::Yes, Validate::Yes).map_err(|e| format!("proof does not decode: {e}"))
}

/// The Groth16 equation as one 4-pair multi-pairing (one Miller loop, one final exponentiation), for an
/// unprepared key: e(A, B) = e(alpha, beta) * e(IC0 + x*IC1, gamma) * e(C, delta).
pub fn check4(vk: &VerifyingKey<Bn254>, pr: &Proof<Bn254>, x: Fr) -> bool {
    use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
    use ark_ff::Zero;
    let vk_x = (vk.gamma_abc_g1[0] + vk.gamma_abc_g1[1] * x).into_affine();
    let g1s = [pr.a, (-vk.alpha_g1.into_group()).into_affine(), (-vk_x.into_group()).into_affine(), (-pr.c.into_group()).into_affine()];
    let g2s = [pr.b, vk.beta_g2, vk.gamma_g2, vk.delta_g2];
    Bn254::multi_pairing(g1s, g2s).is_zero()
}

/// The engine. `cache_keys = true` memoizes the prepared verifying key per commitment (the co-signer
/// sees the same few programs over and over); `false` decodes and checks the key on every call.
pub struct Groth16Bn254 {
    pub cache_keys: bool,
    cache: Mutex<HashMap<[u8; 32], PreparedVerifyingKey<Bn254>>>,
}

impl Groth16Bn254 {
    pub fn new(cache_keys: bool) -> Self {
        Groth16Bn254 { cache_keys, cache: Mutex::new(HashMap::new()) }
    }

    fn prepared(&self, commit: &[u8; 32], vk: &[u8]) -> Result<PreparedVerifyingKey<Bn254>, String> {
        if self.cache_keys {
            if let Some(p) = self.cache.lock().unwrap().get(commit) {
                return Ok(p.clone());
            }
        }
        let vk = decode_vk(vk)?;
        let p = ark_groth16::prepare_verifying_key(&vk);
        if self.cache_keys {
            self.cache.lock().unwrap().insert(*commit, p.clone());
        }
        Ok(p)
    }

    /// `engine-api/1` evaluate. `commitment` is `ProgramCommitment.program` (32 bytes), `view` the
    /// consensus-encoded transaction the co-signer built (the real transaction, or the level 2 blind
    /// view), `witness` as `encode_witness`.
    ///
    /// Malformed bytes are errors; a well-formed request whose proof does not hold is a refusal.
    pub fn evaluate(&self, commitment_bytes: &[u8], view: &[u8], witness: &[u8]) -> Result<Verdict, EngineError> {
        let commit: [u8; 32] = commitment_bytes
            .try_into()
            .map_err(|_| EngineError::Malformed("commitment is not 32 bytes".into()))?;
        let w = decode_witness(witness)?;
        let outs = tx_outputs(view)?;
        let refuse = |r: String| Ok(Verdict { decision: Decision::Refuse(r), cost: COST_MWU });
        if commitment(w.vk, &w.c) != commit {
            return refuse("witness key and C do not hash to the commitment".into());
        }
        let signal = bound_signal(&outputs_hash(&outs), &w.c);
        let input = Fr::from_be_bytes_mod_order(&signal); // < 2^253 < r: exact
        let ok = if self.cache_keys {
            let pvk = match self.prepared(&commit, w.vk) {
                Ok(p) => p,
                Err(e) => return refuse(e),
            };
            let proof = match decode_proof(w.proof) {
                Ok(p) => p,
                Err(e) => return refuse(e),
            };
            Groth16::<Bn254>::verify_proof(&pvk, &proof, &[input]).unwrap_or(false)
        } else {
            let vk = match decode_vk(w.vk) {
                Ok(v) => v,
                Err(e) => return refuse(e),
            };
            let proof = match decode_proof(w.proof) {
                Ok(p) => p,
                Err(e) => return refuse(e),
            };
            check4(&vk, &proof, input)
        };
        if ok {
            Ok(Verdict { decision: Decision::Accept, cost: COST_MWU })
        } else {
            refuse("proof does not verify for this view and C".into())
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// snarkjs JSON → arkworks (toolchain side, not the engine)
pub mod snarkjs {
    use super::*;
    use ark_bn254::{Fq, Fq2};
    use serde_json::Value;
    use std::str::FromStr;

    fn fq(v: &Value) -> Fq {
        Fq::from_str(v.as_str().unwrap()).unwrap()
    }
    pub fn g1(v: &Value) -> G1Affine {
        G1Affine::new(fq(&v[0]), fq(&v[1]))
    }
    pub fn g2(v: &Value) -> G2Affine {
        G2Affine::new(Fq2::new(fq(&v[0][0]), fq(&v[0][1])), Fq2::new(fq(&v[1][0]), fq(&v[1][1])))
    }
    pub fn vk(v: &Value) -> VerifyingKey<Bn254> {
        VerifyingKey {
            alpha_g1: g1(&v["vk_alpha_1"]),
            beta_g2: g2(&v["vk_beta_2"]),
            gamma_g2: g2(&v["vk_gamma_2"]),
            delta_g2: g2(&v["vk_delta_2"]),
            gamma_abc_g1: v["IC"].as_array().unwrap().iter().map(g1).collect(),
        }
    }
    pub fn proof(v: &Value) -> Proof<Bn254> {
        Proof { a: g1(&v["pi_a"]), b: g2(&v["pi_b"]), c: g1(&v["pi_c"]) }
    }
}

// ---------------------------------------------------------------------------------------------------
// The body of a whole-Groth16 jet (tools/jet-plan/PLAN.md): fixed-size big-endian inputs, as a Simplicity
// jet would read them from its source frame. Layout (EIP-197 point encoding: Fq big-endian, Fq2 as
// (imaginary, real)):
//   vk    576 bytes = alpha G1(64) || beta G2(128) || gamma G2(128) || delta G2(128) || IC0 G1(64) || IC1 G1(64)
//   proof 256 bytes = A G1(64) || B G2(128) || C G1(64)
//   input  32 bytes = the public input, big-endian, must be < r
// Returns 1 (verifies), 0 (does not), -1 (malformed: a coordinate >= p, a point off the curve or outside
// the prime-order subgroup, an input >= r). A jet would fail (SIMPLICITY_ERR_EXEC_JET) on anything but 1.
pub mod jet {
    use super::*;
    use ark_bn254::{Fq, Fq2};
    use ark_ff::BigInteger;

    pub const VK_RAW: usize = 576;
    pub const PROOF_RAW: usize = 256;

    fn fq(b: &[u8]) -> Option<Fq> {
        let v = Fq::from_be_bytes_mod_order(b);
        (v.into_bigint().to_bytes_be() == b).then_some(v) // canonical (< p) only
    }
    fn g1(b: &[u8]) -> Option<G1Affine> {
        let p = G1Affine::new_unchecked(fq(&b[..32])?, fq(&b[32..64])?);
        (p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()).then_some(p)
    }
    fn g2(b: &[u8]) -> Option<G2Affine> {
        let x = Fq2::new(fq(&b[32..64])?, fq(&b[..32])?);
        let y = Fq2::new(fq(&b[96..128])?, fq(&b[64..96])?);
        let p = G2Affine::new_unchecked(x, y);
        (p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()).then_some(p)
    }
    fn put_fq(out: &mut Vec<u8>, v: &Fq) {
        out.extend(v.into_bigint().to_bytes_be());
    }
    pub fn g1_raw(out: &mut Vec<u8>, p: &G1Affine) {
        put_fq(out, &p.x);
        put_fq(out, &p.y);
    }
    pub fn g2_raw(out: &mut Vec<u8>, p: &G2Affine) {
        put_fq(out, &p.x.c1);
        put_fq(out, &p.x.c0);
        put_fq(out, &p.y.c1);
        put_fq(out, &p.y.c0);
    }
    pub fn vk_raw(vk: &VerifyingKey<Bn254>) -> Vec<u8> {
        assert_eq!(vk.gamma_abc_g1.len(), 2);
        let mut o = Vec::new();
        g1_raw(&mut o, &vk.alpha_g1);
        g2_raw(&mut o, &vk.beta_g2);
        g2_raw(&mut o, &vk.gamma_g2);
        g2_raw(&mut o, &vk.delta_g2);
        g1_raw(&mut o, &vk.gamma_abc_g1[0]);
        g1_raw(&mut o, &vk.gamma_abc_g1[1]);
        o
    }
    pub fn proof_raw(p: &Proof<Bn254>) -> Vec<u8> {
        let mut o = Vec::new();
        g1_raw(&mut o, &p.a);
        g2_raw(&mut o, &p.b);
        g1_raw(&mut o, &p.c);
        o
    }

    pub fn verify(vk: &[u8; VK_RAW], proof: &[u8; PROOF_RAW], input: &[u8; 32]) -> i32 {
        let go = || -> Option<bool> {
            let vk = VerifyingKey::<Bn254> {
                alpha_g1: g1(&vk[0..64])?,
                beta_g2: g2(&vk[64..192])?,
                gamma_g2: g2(&vk[192..320])?,
                delta_g2: g2(&vk[320..448])?,
                gamma_abc_g1: vec![g1(&vk[448..512])?, g1(&vk[512..576])?],
            };
            let pr = Proof::<Bn254> { a: g1(&proof[0..64])?, b: g2(&proof[64..192])?, c: g1(&proof[192..256])? };
            let x = Fr::from_be_bytes_mod_order(input);
            if x.into_bigint().to_bytes_be() != input {
                return None;
            }
            Some(check4(&vk, &pr, x))
        };
        match go() {
            Some(true) => 1,
            Some(false) => 0,
            None => -1,
        }
    }

    /// C ABI for the jet (libsimplicity would declare it `extern` and link the Rust staticlib, the same way
    /// gateexec/shepherd already link rust_malloc/rust_free into the C engine).
    ///
    /// # Safety
    /// `vk`, `proof`, `input` must point to 576, 256 and 32 readable bytes.
    #[no_mangle]
    pub unsafe extern "C" fn zk_bn254_groth16_verify1(vk: *const u8, proof: *const u8, input: *const u8) -> i32 {
        let vk = &*(vk as *const [u8; VK_RAW]);
        let proof = &*(proof as *const [u8; PROOF_RAW]);
        let input = &*(input as *const [u8; 32]);
        verify(vk, proof, input)
    }
}
