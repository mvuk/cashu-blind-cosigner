pragma circom 2.0.0;

// 01 variant: a puzzle bounty. "I know a, b in [2, 2^64) with a * b = N" (factoring N, N < 2^128).
// Same binding: root over [vh, N]. Private: a, b.
include "public_merkle.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";

template PayForFactor() {
    signal input a;
    signal input b;
    signal input N;
    signal input vh[2];
    signal output root;

    // range: a, b < 2^64 (so a*b cannot wrap the field), and a, b >= 2
    component ra = Num2Bits(64); ra.in <== a;
    component rb = Num2Bits(64); rb.in <== b;
    component ga = GreaterEqThan(64); ga.in[0] <== a; ga.in[1] <== 2; ga.out === 1;
    component gb = GreaterEqThan(64); gb.in[0] <== b; gb.in[1] <== 2; gb.out === 1;
    a * b === N;

    component m = PublicMerkleRoot(1);
    m.sighash[0] <== vh[0];
    m.sighash[1] <== vh[1];
    m.values[0] <== N;
    root <== m.root;
}

component main = PayForFactor();
