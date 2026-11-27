// prune: parse an Elements-text program, prune against the dummy env, execute, write consensus bytes.
//   prune <program.simpl> <witness.json> <out-prefix>
use groth_harness::{env, witness};
use simplicity::human_encoding::Forest;
use simplicity::jet::Elements;
use simplicity::BitMachine;
use std::time::Instant;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let t = Instant::now();
    let text = std::fs::read_to_string(&a[0]).unwrap();
    let forest = Forest::parse::<Elements>(&text).expect("parse");
    eprintln!("parse: {:.2?}", t.elapsed());
    let w = witness::load(&a[1]);
    let dummy = env::dummy();
    simplicity::types::Context::with_context(|ctx| {
        let t = Instant::now();
        let node = forest.to_witness_node(&ctx, &w).expect("main");
        let program = node.finalize_pruned(&dummy).expect("finalize_pruned");
        eprintln!("type+prune (one exec): {:.2?}", t.elapsed());
        let t = Instant::now();
        let mut mac = BitMachine::for_program(&program).unwrap();
        mac.exec(&program, &dummy).expect("exec");
        eprintln!("exec (rust BitMachine, Elements C jets): {:.2?}", t.elapsed());
        let (p, wi) = program.to_vec_with_witness();
        std::fs::write(format!("{}.prog", a[2]), &p).unwrap();
        std::fs::write(format!("{}.wit", a[2]), &wi).unwrap();
        let b = program.bounds();
        println!("elements_cmr={} cost={} prog_bytes={} wit_bytes={} cells={} frames={}",
            program.cmr(), b.cost, p.len(), wi.len(), b.extra_cells, b.extra_frames);
    });
}
