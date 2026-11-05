pragma circom 2.1.0;
// 11 private collateral, TLSNotary-commitment path (skeleton).
// A TLSNotary attestation (notary-signed; the PROGRAM checks the notary signature natively) commits to a
// byte range of the bank's HTTPS response as H = SHA256(range || blinder16).  Skeleton range (44 bytes,
// fixed template; a real API response needs a variable-offset parser):
//     {"acct":"DDDDDDDD","balance":"DDDDDDDDDDDD"}      balance in cents
// Statement: range opens H, matches the template, balance >= N; nullifier = Poseidon(acct, epoch).
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template Digits(n) {               // n ASCII digits -> value
    signal input b[n];
    signal output v;
    component lt[n]; component nb[n];
    var acc = 0;
    for (var i = 0; i < n; i++) {
        nb[i] = Num2Bits(4); nb[i].in <== b[i] - 48;
        lt[i] = LessThan(4); lt[i].in[0] <== b[i] - 48; lt[i].in[1] <== 10; lt[i].out === 1;
        acc = acc * 10 + (b[i] - 48);
    }
    v <== acc;
}

template Collateral() {
    var L = 44;
    signal input vh[2];             // PUBLIC leaf 0 (binding only: the loan program checks amounts natively)
    signal input H[2];              // PUBLIC: the attestation's plaintext-hash commitment (limbs)
    signal input N;                 // PUBLIC: threshold, cents
    signal input epoch;             // PUBLIC: e.g. day number, from the program's clock
    signal input nullifier;         // PUBLIC: one loan per account per epoch at this co-signer

    signal input range[L];          // private bytes
    signal input blinder[16];       // private bytes

    // template bytes
    var T[44] = [123,34,97,99,99,116,34,58,34, 0,0,0,0,0,0,0,0, 34,44,34,98,97,108,97,110,99,101,34,58,34,
                 0,0,0,0,0,0,0,0,0,0,0,0, 34,125];
    for (var i = 0; i < L; i++) {
        if (T[i] != 0) { range[i] === T[i]; }
    }
    component acct = Digits(8);
    for (var i = 0; i < 8; i++) { acct.b[i] <== range[9 + i]; }
    component bal = Digits(12);
    for (var i = 0; i < 12; i++) { bal.b[i] <== range[30 + i]; }

    // H = SHA256(range || blinder)
    component sha = Sha256(8 * (L + 16));
    component bb[L + 16];
    for (var i = 0; i < L + 16; i++) {
        bb[i] = Num2Bits(8);
        bb[i].in <== (i < L) ? range[i] : blinder[i - L];
        for (var j = 0; j < 8; j++) { sha.in[8 * i + j] <== bb[i].out[7 - j]; }
    }
    var hi = 0; var lo = 0; var pw = 1;
    for (var i = 127; i >= 0; i--) { hi += sha.out[i] * pw; lo += sha.out[128 + i] * pw; pw = pw * 2; }
    H[0] === hi;
    H[1] === lo;

    component ge = GreaterEqThan(64);
    ge.in[0] <== bal.v; ge.in[1] <== N;
    ge.out === 1;

    component nf = Poseidon(2);
    nf.inputs[0] <== acct.v; nf.inputs[1] <== epoch;
    nf.out === nullifier;

    // vh: carried as a public input so the proof cannot be replayed onto another payment
    signal vhSq[2];
    vhSq[0] <== vh[0] * vh[0];
    vhSq[1] <== vh[1] * vh[1];
}
