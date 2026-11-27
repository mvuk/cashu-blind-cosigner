//! btcprune: a Simplicity text program with Bitcoin jets → pruned consensus bytes, run in rust-simplicity's
//! Bit Machine against a real Bitcoin transaction (Bitcoin jets execute through libsimplicity C).
//!
//!   btcprune <program.simpl> <witness.json> <tx.json> <out-prefix>
//!
//! tx.json is stage0-gate/gate_tx.py's output: {"tx": hex, "outputs": [[value, spk_hex]], ...}. The single
//! input spends a prevout of value 0 with an empty script (the engine is given the same prevouts).
//! Writes <out-prefix>.prog and <out-prefix>.wit, and prints the Bitcoin CMR and the static cost bound.
mod witness;

use bitcoin::consensus::Decodable;
use bitcoin::taproot::ControlBlock;
use simplicity::human_encoding::Forest;
use simplicity::jet::bitcoin::BitcoinEnv;
use simplicity::jet::Bitcoin;
use simplicity::{BitMachine, Cmr};
use std::time::Instant;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 4 {
        eprintln!("usage: btcprune <program.simpl> <witness.json> <tx.json> <out-prefix>");
        std::process::exit(2);
    }
    let t = Instant::now();
    let text = std::fs::read_to_string(&a[0]).expect("read program");
    let forest = Forest::parse::<Bitcoin>(&text).expect("parse");
    eprintln!("parse: {:.2?}", t.elapsed());
    let w = witness::load(&a[1]);

    let txj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let txb = hex::decode(txj["tx"].as_str().unwrap()).unwrap();
    let tx = bitcoin::Transaction::consensus_decode(&mut &txb[..]).expect("tx");
    let utxos = vec![bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::new() }];
    // a control block with the generator's x as internal key (no jet the gate uses reads the tap env)
    let mut cb = vec![0xc0u8];
    cb.extend(hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap());
    let control = ControlBlock::decode(&cb).expect("control block");
    let env = BitcoinEnv::new(&tx, &utxos, 0, Cmr::from_byte_array([0; 32]), control);

    simplicity::types::Context::with_context(|ctx| {
        let t = Instant::now();
        let node = forest.to_witness_node(&ctx, &w).expect("main");
        let program = node.finalize_pruned(&env).expect("finalize_pruned (the program failed on this transaction)");
        eprintln!("type+prune: {:.2?}", t.elapsed());
        let t = Instant::now();
        let mut mac = BitMachine::for_program(&program).unwrap();
        mac.exec(&program, &env).expect("exec");
        eprintln!("exec (Bit Machine, Bitcoin C jets): {:.2?}", t.elapsed());
        let (p, wi) = program.to_vec_with_witness();
        std::fs::write(format!("{}.prog", a[3]), &p).unwrap();
        std::fs::write(format!("{}.wit", a[3]), &wi).unwrap();
        let b = program.bounds();
        println!(
            "{{\"bitcoin_cmr\":\"{}\",\"cost_mwu\":\"{}\",\"prog_bytes\":{},\"wit_bytes\":{}}}",
            program.cmr(), b.cost, p.len(), wi.len()
        );
    });
}
