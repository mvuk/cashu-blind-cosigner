//! bip340verify <xonly_hex> <msg32_hex> <sig64_hex>  → prints true/false (libsecp256k1 via rust-bitcoin)
use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let pk = XOnlyPublicKey::from_slice(&hex::decode(&a[0]).unwrap()).expect("key");
    let msg = Message::from_digest(hex::decode(&a[1]).unwrap().try_into().expect("32-byte message"));
    let sig = Signature::from_slice(&hex::decode(&a[2]).unwrap()).expect("signature");
    println!("{}", Secp256k1::verification_only().verify_schnorr(&sig, &msg, &pk).is_ok());
}
