// btccmr <prefix>: decode <prefix>.prog/.wit with the Bitcoin jet set (vendored rust-simplicity-btc), print CMR + bounds
use simplicity::jet::Bitcoin;
use simplicity::{BitIter, RedeemNode};
fn main() {
    let p = std::env::args().nth(1).unwrap();
    let prog = std::fs::read(format!("{p}.prog")).unwrap();
    let wit = std::fs::read(format!("{p}.wit")).unwrap();
    let t = std::time::Instant::now();
    let n = RedeemNode::decode::<_, _, Bitcoin>(BitIter::from(prog.into_iter()), BitIter::from(wit.into_iter())).expect("decode");
    let b = n.bounds();
    println!("bitcoin_cmr={} cost={} cells={} frames={} decode={:.2?}", n.cmr(), b.cost, b.extra_cells, b.extra_frames, t.elapsed());
}
