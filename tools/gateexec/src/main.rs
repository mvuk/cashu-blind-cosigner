//! gateexec: run a pruned program in the shepherd SimplicityOS engine's C path (libsimplicity Bitcoin
//! application, same glue as shepherd-simplicityos simplicity-ark/src/btc.rs) against a gate transaction.
//!
//!   gateexec <prefix> <bitcoin_cmr_hex> <tx.json> <budget_wu>...
//!
//! Prints one JSON line per budget: {"budget_wu", "accepted", "error", "ms"}.
mod btc;
use bitcoin::hashes::Hash;
use std::fmt;
pub const COST_CEILING_MWU: u64 = 40_000_000;
pub type Prevout = (u64, Vec<u8>);
#[derive(Debug)]
pub enum Error { Malformed(String), #[allow(dead_code)] CmrMismatch { committed: [u8; 32], presented: [u8; 32] }, OverBudget(String), Rejected(String) }
impl fmt::Display for Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{:?}", self) } }
pub fn decode_envelope(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let rest = bytes.strip_prefix(&b"SMPL\x01"[..]).ok_or_else(|| Error::Malformed("magic".into()))?;
    let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
    Ok(rest[4..].split_at(len))
}
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let prog = std::fs::read(format!("{}.prog", a[0])).unwrap();
    let wit = std::fs::read(format!("{}.wit", a[0])).unwrap();
    let cmr: [u8; 32] = hex::decode(&a[1]).unwrap().try_into().unwrap();
    let txj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let tx = hex::decode(txj["tx"].as_str().unwrap()).unwrap();
    let prevouts = vec![(0u64, Vec::new())];
    for b in &a[3..] {
        let budget: i64 = b.parse().unwrap();
        let t = std::time::Instant::now();
        let r = btc::exec(&cmr, &tx, &prevouts, 0, [0x79; 32], &prog, &wit, 0, budget);
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        let (ok, err) = match r.as_ref().map(|e| btc::verdict(*e)) {
            Ok(Ok(())) => (true, String::new()),
            Ok(Err(e)) => (false, e.to_string()),
            Err(e) => (false, e.to_string()),
        };
        // the OS core signs only on accept: a BIP340 signature by the (dev) co-signer key over the BIP341
        // key-path sighash of input 0, verified against the co-signer's x-only key
        let sig = if ok { sign(&tx, &prevouts) } else { "null".into() };
        println!("{{\"budget_wu\":{budget},\"accepted\":{ok},\"error\":{:?},\"ms\":{ms:.1},\"cosigner_signature\":{sig}}}", err);
    }
}

fn sign(txb: &[u8], prevouts: &[Prevout]) -> String {
    use bitcoin::consensus::Decodable;
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    let tx = bitcoin::Transaction::consensus_decode(&mut &txb[..]).unwrap();
    let outs: Vec<bitcoin::TxOut> = prevouts.iter().map(|(v, s)| bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(*v), script_pubkey: bitcoin::ScriptBuf::from_bytes(s.clone()) }).collect();
    let sh = SighashCache::new(&tx).taproot_key_spend_signature_hash(0, &Prevouts::All(&outs), TapSighashType::Default).unwrap();
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x5c; 32]).unwrap()); // dev co-signer key
    let msg = Message::from_digest(sh.to_byte_array());
    let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
    let (xonly, _) = kp.x_only_public_key();
    let verified = secp.verify_schnorr(&sig, &msg, &xonly).is_ok();
    format!("{{\"sighash\":\"{}\",\"cosigner_xonly\":\"{}\",\"sig\":\"{}\",\"verifies\":{}}}",
        hex::encode(sh.to_byte_array()), xonly, hex::encode(sig.serialize()), verified)
}
