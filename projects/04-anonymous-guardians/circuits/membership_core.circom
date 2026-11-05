pragma circom 2.1.0;

// Shared Semaphore-style membership core for projects 04, 07 and 13.
// Skeleton only: Poseidon binary Merkle tree, the vh binding as two public 128-bit limbs.
// (The real build folds every public value into simple-groth16's SHA-256 public-values
// Merkle root, vh = leaf 0; see ~/simple-groth16/circuits/public_merkle.circom.)

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";

// Root of a depth-D Poseidon(2) binary tree from a leaf and its path.
// pathIndices[i] = 1 means the running node is the right child at level i.
// index = sum pathIndices[i] * 2^i (the leaf position), exported for distinctness checks.
template MerkleRoot(D) {
    signal input leaf;
    signal input pathElements[D];
    signal input pathIndices[D];
    signal output root;
    signal output index;

    component h[D];
    component mx[D];
    signal node[D + 1];
    node[0] <== leaf;
    var acc = 0;
    for (var i = 0; i < D; i++) {
        pathIndices[i] * (1 - pathIndices[i]) === 0;
        mx[i] = MultiMux1(2);
        mx[i].c[0][0] <== node[i];
        mx[i].c[0][1] <== pathElements[i];
        mx[i].c[1][0] <== pathElements[i];
        mx[i].c[1][1] <== node[i];
        mx[i].s <== pathIndices[i];
        h[i] = Poseidon(2);
        h[i].inputs[0] <== mx[i].out[0];
        h[i].inputs[1] <== mx[i].out[1];
        node[i + 1] <== h[i].out;
        acc += pathIndices[i] * (1 << i);
    }
    root <== node[D];
    index <== acc;
}

// The binding leaf: vh (the RECUR logical-payment hash) as two 128-bit limbs, range-checked.
// scope = Poseidon(vh_hi, vh_lo, epoch) is what signatures and nullifiers commit to.
template VhScope() {
    signal input vh_hi;
    signal input vh_lo;
    signal input epoch;
    signal output scope;
    component bh = Num2Bits(128);
    component bl = Num2Bits(128);
    bh.in <== vh_hi;
    bl.in <== vh_lo;
    component p = Poseidon(3);
    p.inputs[0] <== vh_hi;
    p.inputs[1] <== vh_lo;
    p.inputs[2] <== epoch;
    scope <== p.out;
}

// Semaphore identity: commitment = Poseidon(secret); member of root; nullifier = Poseidon(secret, extNullifier).
template Identity(D) {
    signal input secret;
    signal input pathElements[D];
    signal input pathIndices[D];
    signal input extNullifier;
    signal output root;
    signal output nullifier;
    component c = Poseidon(1);
    c.inputs[0] <== secret;
    component m = MerkleRoot(D);
    m.leaf <== c.out;
    for (var i = 0; i < D; i++) {
        m.pathElements[i] <== pathElements[i];
        m.pathIndices[i] <== pathIndices[i];
    }
    root <== m.root;
    component n = Poseidon(2);
    n.inputs[0] <== secret;
    n.inputs[1] <== extNullifier;
    nullifier <== n.out;
}
