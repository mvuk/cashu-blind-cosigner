// btcexec <prefix> <bitcoin_cmr_hex>: run <prefix>.prog/.wit in libsimplicity C's Bitcoin application
// (the same C sources and glue as shepherd-simplicityos simplicity-ark/src/btc.rs).
mod btc;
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
    let mut wit = std::fs::read(format!("{}.wit", a[0])).unwrap();
    let cmr: [u8; 32] = hex::decode(&a[1]).unwrap().try_into().unwrap();
    let tx = bitcoin::consensus::serialize(&bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn::default()],
        output: vec![bitcoin::TxOut::NULL],
    });
    let prevouts = vec![(0u64, Vec::new())];
    let mut env = b"SMPL\x01".to_vec();
    env.extend_from_slice(&(prog.len() as u32).to_le_bytes()); env.extend_from_slice(&prog); env.extend_from_slice(&wit);
    let t = std::time::Instant::now();
    println!("engine cost_bound_btc (static, binary search over BUDGET_MAX): {:?}  [{:.2?}]", btc::cost_bound_btc(&cmr, &env), t.elapsed());
    for budget in [40_000i64, 49_000, 60_000, 4_000_050] {
        let t = std::time::Instant::now();
        let r = btc::exec(&cmr, &tx, &prevouts, 0, [0x79; 32], &prog, &wit, 0, budget);
        println!("exec budget={budget} WU -> err={:?} verdict={:?}  [{:.2?}]", r, r.as_ref().map(|e| btc::verdict(*e).map_err(|e| e.to_string())), t.elapsed());
    }
    // engine's own entry point (BUDGET_WU = 40,000)
    let t = std::time::Instant::now();
    println!("engine evaluate_view_btc (ceiling 40,000 WU): {:?}  [{:.2?}]", btc::evaluate_view_btc(&cmr, &tx, &prevouts, 0, [0x79; 32], &env).map_err(|e| e.to_string()), t.elapsed());
    // tamper: flip one witness bit
    let mid = wit.len() / 2; wit[mid] ^= 1;
    let r = btc::exec(&cmr, &tx, &prevouts, 0, [0x79; 32], &prog, &wit, 0, 60_000);
    println!("tampered witness (budget 60,000): err={:?} {:?}", r, r.as_ref().map(|e| btc::verdict(*e).map_err(|e| e.to_string())));
    // wrong CMR (Elements CMR)
    if let Some(ecmr) = a.get(2) { let e: [u8; 32] = hex::decode(ecmr).unwrap().try_into().unwrap(); wit[mid] ^= 1;
        let r = btc::exec(&e, &tx, &prevouts, 0, [0x79; 32], &prog, &wit, 0, 60_000);
        println!("with the Elements CMR: err={:?}", r); }
}
