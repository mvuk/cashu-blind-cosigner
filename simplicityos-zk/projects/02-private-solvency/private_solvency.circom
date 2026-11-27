pragma circom 2.1.6;

// 02-private-solvency (SKELETON). A Cashu mint's reserve covers its outstanding ecash, without revealing
// the reserve or the liabilities.
//
//   public  vh[2]          the RECUR logical-payment hash (binding leaf 0), two 128-bit limbs
//   public  rootI, rootS   Poseidon sum-tree roots of issued (blind signatures) and spent (proofs, Y)
//   public  cR             SHA-256(u64be(reserve) || salt) with its top 3 bits cleared: the program
//                          recomputes it natively from the change amount `rest` and a witness salt
//   private the leaves (id, amount) of both trees, reserve, salt
//
// Skeleton parameters: one tree each of 2^DEPTH leaves (DEPTH = 3, so 8 + 8), recomputed in full; no
// epoch append (MMR frontier), no distinctness of leaf ids. In the real build every public value is a
// leaf of the SHA-256 public-values Merkle root (circuits/public_merkle.circom), the one public signal.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/sha256/sha256.circom";

// a valid amount: 0 (padding) or a power of two below 2^64 (a Cashu denomination)
template Denomination() {
    signal input a;
    component b = Num2Bits(64);
    b.in <== a;
    var s = 0;
    for (var i = 0; i < 64; i++) { s += b.out[i]; }
    signal ones <== s;
    ones * (ones - 1) === 0;
}

// node = Poseidon(left, right, sum), leaf = Poseidon(id, amount); sums cannot wrap (< 2^(64 + DEPTH))
template SumTree(depth) {
    var n = 1 << depth;
    signal input id[n];
    signal input amt[n];
    signal output root;
    signal output sum;

    signal h[2 * n];
    signal s[2 * n];
    component leafH[n];
    component den[n];
    for (var i = 0; i < n; i++) {
        den[i] = Denomination();
        den[i].a <== amt[i];
        leafH[i] = Poseidon(2);
        leafH[i].inputs[0] <== id[i];
        leafH[i].inputs[1] <== amt[i];
        h[n + i] <== leafH[i].out;
        s[n + i] <== amt[i];
    }
    component nodeH[n];
    for (var k = n - 1; k >= 1; k--) {
        s[k] <== s[2 * k] + s[2 * k + 1];
        nodeH[k] = Poseidon(3);
        nodeH[k].inputs[0] <== h[2 * k];
        nodeH[k].inputs[1] <== h[2 * k + 1];
        nodeH[k].inputs[2] <== s[k];
        h[k] <== nodeH[k].out;
    }
    root <== h[1];
    sum <== s[1];
}

template PrivateSolvency(DEPTH) {
    var n = 1 << DEPTH;
    signal input vh[2];
    signal input issuedId[n];
    signal input issuedAmt[n];
    signal input spentId[n];
    signal input spentAmt[n];
    signal input reserve;
    signal input salt[2];
    signal output rootI;
    signal output rootS;
    signal output cR;

    // bind vh into the R1CS (an unconstrained public input is malleable)
    signal vhSq[2];
    vhSq[0] <== vh[0] * vh[0];
    vhSq[1] <== vh[1] * vh[1];

    component ti = SumTree(DEPTH);
    component ts = SumTree(DEPTH);
    for (var i = 0; i < n; i++) {
        ti.id[i] <== issuedId[i];
        ti.amt[i] <== issuedAmt[i];
        ts.id[i] <== spentId[i];
        ts.amt[i] <== spentAmt[i];
    }
    rootI <== ti.root;
    rootS <== ts.root;

    // outstanding = sum(I) - sum(S) >= 0, and reserve >= outstanding
    signal outstanding <== ti.sum - ts.sum;
    component outBits = Num2Bits(64 + DEPTH);
    outBits.in <== outstanding;
    component rBits = Num2Bits(64);
    rBits.in <== reserve;
    component covered = LessEqThan(64 + DEPTH);
    covered.in[0] <== outstanding;
    covered.in[1] <== reserve;
    covered.out === 1;

    // cR = SHA-256(u64be(reserve) || salt_hi(16 B) || salt_lo(16 B)), masked to 253 bits
    component hi = Num2Bits(128);
    component lo = Num2Bits(128);
    hi.in <== salt[0];
    lo.in <== salt[1];
    component sha = Sha256(320);
    for (var i = 0; i < 64; i++) { sha.in[i] <== rBits.out[63 - i]; }
    for (var i = 0; i < 128; i++) {
        sha.in[64 + i] <== hi.out[127 - i];
        sha.in[192 + i] <== lo.out[127 - i];
    }
    var acc = 0;
    var pw = 1;
    for (var i = 255; i >= 3; i--) {
        acc += sha.out[i] * pw;
        pw = pw * 2;
    }
    cR <== acc;
}

component main {public [vh]} = PrivateSolvency(3);
