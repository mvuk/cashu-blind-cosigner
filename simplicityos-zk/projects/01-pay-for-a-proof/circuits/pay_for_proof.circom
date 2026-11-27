pragma circom 2.0.0;

// 01 pay-for-a-proof, Poseidon-preimage bounty (skeleton).
//
// Statement: I know x with Poseidon(x) = H, and this proof is for the logical payment vh.
// One public signal: root = SHA-256 Merkle root of [vh, H] (depth 1), top three bits cleared
// (public_merkle.circom, copied verbatim from ~/simple-groth16/circuits/).
//   leaf 0 = vh, the RECUR logical-payment hash sha(sha(values) || sha(spks)), as two 128-bit limbs
//   leaf 1 = H, the bounty's Poseidon commitment (a program constant: the program's one sibling)
// Private: x.
// One verifying key serves every Poseidon-preimage bounty: H differs per bounty, not per circuit.
include "public_merkle.circom";
include "circomlib/circuits/poseidon.circom";

template PayForProof() {
    signal input x;        // private: the preimage
    signal input H;        // public value (leaf 1): Poseidon(x)
    signal input vh[2];    // public value (leaf 0): logical payment hash, high/low 128-bit limbs
    signal output root;    // the circuit's only public signal

    component p = Poseidon(1);
    p.inputs[0] <== x;
    p.out === H;

    component m = PublicMerkleRoot(1);
    m.sighash[0] <== vh[0];   // "sighash" slot of the template = vh in logical-payment mode
    m.sighash[1] <== vh[1];
    m.values[0] <== H;
    root <== m.root;
}

component main = PayForProof();
