//! prunesrv: tools/btcprune as a long-running local server (simplicityos-zk integration).
//!
//! Parsing a 2.7 MB Groth16 verifier text takes ~2 min; pruning it against one transaction takes ~3 s.
//! The regtest evidence provider needs a fresh pruned program + witness for every transaction the
//! co-signer evaluates (every checkpoint stage), so this parses each program once and then serves:
//!
//!   prunesrv <port> <name>=<program.simpl> ...
//!   request  (one line):  <name> <witness.json> <tx.json> <out-prefix>
//!   response (one line):  {"bitcoin_cmr", "cost_mwu", "prog_bytes", "wit_bytes"} or {"error": ...}
//!
//! tx.json is {"tx": hex}. Every input's prevout is given as (0, empty script): the Groth16 gate reads
//! only outputs_hash, as in btcprune. The same libsimplicity C jets as the engine run the program, so a
//! transaction the proof is not bound to fails here too ("finalize_pruned").
mod witness;

use bitcoin::consensus::Decodable;
use bitcoin::taproot::ControlBlock;
use simplicity::human_encoding::Forest;
use simplicity::jet::bitcoin::BitcoinEnv;
use simplicity::jet::Bitcoin;
use simplicity::{BitMachine, Cmr};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::time::Instant;

fn prune(forest: &Forest, wit: &str, txp: &str, out: &str) -> Result<String, String> {
    let w = witness::load(wit);
    let txj: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(txp).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let txb = hex::decode(txj["tx"].as_str().ok_or("tx")?).map_err(|e| e.to_string())?;
    let tx = bitcoin::Transaction::consensus_decode(&mut &txb[..]).map_err(|e| e.to_string())?;
    let utxos: Vec<bitcoin::TxOut> = tx.input.iter().map(|_| bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::new() }).collect();
    let mut cb = vec![0xc0u8];
    cb.extend(hex::decode("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap());
    let control = ControlBlock::decode(&cb).map_err(|e| e.to_string())?;
    let env = BitcoinEnv::new(&tx, &utxos, 0, Cmr::from_byte_array([0; 32]), control);
    simplicity::types::Context::with_context(|ctx| {
        let node = forest.to_witness_node(&ctx, &w).ok_or("main")?;
        let program = node.finalize_pruned(&env).map_err(|e| format!("finalize_pruned (the program failed on this transaction): {e}"))?;
        let mut mac = BitMachine::for_program(&program).map_err(|e| e.to_string())?;
        mac.exec(&program, &env).map_err(|e| format!("exec: {e}"))?;
        let (p, wi) = program.to_vec_with_witness();
        std::fs::write(format!("{out}.prog"), &p).map_err(|e| e.to_string())?;
        std::fs::write(format!("{out}.wit"), &wi).map_err(|e| e.to_string())?;
        let b = program.bounds();
        Ok(format!("{{\"bitcoin_cmr\":\"{}\",\"cost_mwu\":\"{}\",\"prog_bytes\":{},\"wit_bytes\":{}}}", program.cmr(), b.cost, p.len(), wi.len()))
    })
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 2 {
        eprintln!("usage: prunesrv <port> <name>=<program.simpl> ...");
        std::process::exit(2);
    }
    // parse every program in parallel (each takes ~2 min)
    let programs: HashMap<String, Forest> = std::thread::scope(|sc| {
        let hs: Vec<_> = a[1..].iter().map(|spec| sc.spawn(move || {
            let (name, path) = spec.split_once('=').expect("name=path");
            let t = Instant::now();
            let text = std::fs::read_to_string(path).expect("read program");
            let f = Forest::parse::<Bitcoin>(&text).expect("parse");
            eprintln!("prunesrv: parsed {name} ({path}) in {:.1?}", t.elapsed());
            (name.to_string(), f)
        })).collect();
        hs.into_iter().map(|h| h.join().expect("parse thread")).collect()
    });
    let listener = TcpListener::bind(format!("127.0.0.1:{}", a[0])).expect("bind");
    eprintln!("prunesrv: ready on 127.0.0.1:{}", a[0]);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let mut line = String::new();
        if BufReader::new(&s).read_line(&mut line).is_err() { continue }
        let f: Vec<&str> = line.split_whitespace().collect();
        let t = Instant::now();
        let reply = if f.len() == 1 && f[0] == "ping" {
            "{\"ok\":true}".to_string()
        } else if f.len() == 2 && f[0] == "cmr" {
            // the commitment CMR of a program, without a witness (it does not depend on one)
            match programs.get(f[1]) {
                Some(forest) => simplicity::types::Context::with_context(|ctx| match forest.to_witness_node(&ctx, &HashMap::new()) {
                    Some(n) => format!("{{\"cmr\":\"{}\"}}", n.cmr()),
                    None => "{\"error\":\"no main\"}".to_string(),
                }),
                None => serde_json::json!({"error": format!("unknown program {}", f[1])}).to_string(),
            }
        } else if f.len() != 4 {
            "{\"error\":\"request: <name> <witness.json> <tx.json> <out-prefix>\"}".to_string()
        } else if let Some(forest) = programs.get(f[0]) {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prune(forest, f[1], f[2], f[3]))) {
                Ok(Ok(j)) => j,
                Ok(Err(e)) => serde_json::json!({"error": e}).to_string(),
                Err(_) => "{\"error\":\"panic while pruning\"}".to_string(),
            }
        } else {
            serde_json::json!({"error": format!("unknown program {}", f[0])}).to_string()
        };
        eprintln!("prunesrv: {} -> {} ({:.1?})", line.trim(), &reply[..reply.len().min(120)], t.elapsed());
        let _ = writeln!(s, "{reply}");
    }
}
