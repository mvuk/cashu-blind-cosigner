pragma circom 2.0.0;

// 06 unlinkable ecash exit, design (ii): a mint-maintained Poseidon tree of issued note commitments.
// SKELETON. Needs mint cooperation (CDK): at issuance the wallet sends cm = Poseidon(x, amount, rho)
// beside each blinded message B_, and the mint appends cm to an append-only Poseidon tree whose root it
// signs in its epoch manifest (FEASIBILITY 2.2 design 0). The reserve program checks that signature
// natively (BIP340 jet) and records nf in its RECUR state.
//
// Statement: I know (x, rho, path) with cm = Poseidon(x, amount, rho) a leaf of issuedRoot,
//            nf = Poseidon(x, 1) (the exit nullifier), nf not in the mint's last signed spent set
//            (indexed Merkle tree: a low leaf (lv, nextv) with lv < nf < nextv), and this proof is
//            for the logical payment vh.
// Public (one signal): root = SHA-256 Merkle root of [vh, P], P = SHA-256(nf || issuedRoot ||
//            spentRoot || amount) (32-byte BE words). The program recomputes P from values it holds:
//            nf (from the witness, then stored), the two signed roots, the amount it pays out.
// Private: x, rho, issued path, spent low-leaf + path.
// Parameters: D = tree depth (D = 20 here: about 1M notes per epoch tree).
// Simplifications: nf and leaf values are taken < 2^250 (LessThan(250)); a real circuit bounds them.
include "public_merkle.circom";
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";

template MerklePath(D) {
    signal input leaf;
    signal input sib[D];
    signal input dir[D];      // 0: current node is left
    signal output root;
    signal cur[D + 1];
    component h[D]; component ml[D]; component mr[D];
    cur[0] <== leaf;
    for (var i = 0; i < D; i++) {
        dir[i] * (1 - dir[i]) === 0;
        ml[i] = Mux1(); ml[i].c[0] <== cur[i]; ml[i].c[1] <== sib[i]; ml[i].s <== dir[i];
        mr[i] = Mux1(); mr[i].c[0] <== sib[i]; mr[i].c[1] <== cur[i]; mr[i].s <== dir[i];
        h[i] = Poseidon(2); h[i].inputs[0] <== ml[i].out; h[i].inputs[1] <== mr[i].out;
        cur[i + 1] <== h[i].out;
    }
    root <== cur[D];
}

// 32-byte BE word bits of a field element (WordBits from public_merkle.circom)
template NoteExit(D) {
    signal input x; signal input rho; signal input amount;
    signal input isib[D]; signal input idir[D];
    signal input lowV; signal input lowNext; signal input ssib[D]; signal input sdir[D];
    signal input issuedRoot; signal input spentRoot;
    signal input vh[2];
    signal output root;

    component cm = Poseidon(3); cm.inputs[0] <== x; cm.inputs[1] <== amount; cm.inputs[2] <== rho;
    component ip = MerklePath(D); ip.leaf <== cm.out;
    for (var i = 0; i < D; i++) { ip.sib[i] <== isib[i]; ip.dir[i] <== idir[i]; }
    ip.root === issuedRoot;

    component nf = Poseidon(2); nf.inputs[0] <== x; nf.inputs[1] <== 1;

    // non-membership in the spent set: low leaf Poseidon(lowV, lowNext) in spentRoot, lowV < nf < lowNext
    component ll = Poseidon(2); ll.inputs[0] <== lowV; ll.inputs[1] <== lowNext;
    component sp = MerklePath(D); sp.leaf <== ll.out;
    for (var i = 0; i < D; i++) { sp.sib[i] <== ssib[i]; sp.dir[i] <== sdir[i]; }
    sp.root === spentRoot;
    component a = LessThan(250); a.in[0] <== lowV; a.in[1] <== nf.out; a.out === 1;
    component b = LessThan(250); b.in[0] <== nf.out; b.in[1] <== lowNext; b.out === 1;

    // P = SHA-256(nf || issuedRoot || spentRoot || amount)
    component w[4]; component sh = Sha256(1024);
    w[0] = WordBits(); w[0].in <== nf.out;
    w[1] = WordBits(); w[1].in <== issuedRoot;
    w[2] = WordBits(); w[2].in <== spentRoot;
    w[3] = WordBits(); w[3].in <== amount;
    for (var j = 0; j < 4; j++) for (var i = 0; i < 256; i++) sh.in[256 * j + i] <== w[j].out[i];

    // root = SHA-256(vh || P), top three bits cleared
    component v = LimbsBits(); v.in[0] <== vh[0]; v.in[1] <== vh[1];
    component n = HashNode();
    for (var i = 0; i < 256; i++) { n.left[i] <== v.out[i]; n.right[i] <== sh.out[i]; }
    var acc = 0; var pw = 1;
    for (var i = 255; i >= 3; i--) { acc += n.out[i] * pw; pw = pw * 2; }
    root <== acc;
}

component main = NoteExit(20);
