pragma circom 2.0.0;

// Level 1, with change: the universal policy circuit for a REAL payment, a spend with TWO outputs
//
//   output 0   pay    sat to the allowed destination        (the payment)
//   output 1   change sat back to the coin's home script    (the change)
//
// Statement:
//   1. outputs_hash(tx) = vh, computed over BOTH outputs exactly as libsimplicity's Bitcoin env does
//      (bitcoin/env.c; stage0-gate/gate_tx.py):
//        outputs_hash = SHA256( SHA256(u64be pay || u64be change) || SHA256( SHA256(spk0) || SHA256(spk1) ) )
//   2. pay <= cap                                  -- policy: per-spend cap (both 64-bit)
//   3. SHA256(spk0) = allow                        -- policy: the only allowed destination
//   4. SHA256(spk1) = home                         -- policy: change goes back to the coin's own script
//   5. C = Poseidon(cap, allowHi, allowLo, homeHi, homeLo, salt)    -- the salted policy commitment
//   public signal: root of the Merkle tree [vh, C] (public_merkle.circom); the program pins C.
//
// outputs_hash only ever sees SHA256(spk_i), so the circuit takes the two script DIGESTS (allow, home) and
// never the script bytes: hashing the bytes again would only re-derive the same digests (and cost two SHA
// blocks). A spend whose output 0 is not the allowed script, or whose output 1 is not the home script, has
// a different outputs_hash, so its witness fails at statement 1.
//
// The home script is pinned through C. It must not depend on C itself: a coin whose script commits to
// its own program's CMR (which pins C) would be circular. Level 2 (nested/change) avoids that by deriving the
// change script from the coin's own output key in the blind view instead.
// Input amounts are not part of outputs_hash, so level 1 cannot check pay + change = the coin's value: at
// level 1 the co-signer sees the transaction itself; at level 2 the sum is proven against BIP341 sha_amounts.
include "../../circuit/public_merkle.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";

// bits MSB-first (circomlib Sha256 message order) of an n-bit number; range-checks it to n bits
template BitsBE(n) {
    signal input in;
    signal output out[n];
    component b = Num2Bits(n);
    b.in <== in;
    for (var i = 0; i < n; i++) out[i] <== b.out[n - 1 - i];
}

// a 32-byte digest given as two 128-bit limbs (high, low) -> 256 bits MSB-first; range-checks both limbs
template DigestBits() {
    signal input hi;
    signal input lo;
    signal output out[256];
    component h = BitsBE(128);
    component l = BitsBE(128);
    h.in <== hi;
    l.in <== lo;
    for (var i = 0; i < 128; i++) {
        out[i] <== h.out[i];
        out[128 + i] <== l.out[i];
    }
}

// the number of 128 bits, MSB-first
template Num128() {
    signal input in[128];
    signal output out;
    var acc = 0;
    for (var i = 0; i < 128; i++) acc += in[i] * (1 << (127 - i));
    out <== acc;
}

template ChangePolicy() {
    signal input pay;            // output 0's value, sat
    signal input change;         // output 1's value, sat
    signal input cap;            // policy (private)
    signal input allowHi;        // policy (private): SHA-256 of the allowed spk (output 0), high 128 bits
    signal input allowLo;        //                                                     low 128 bits
    signal input homeHi;         // policy (private): SHA-256 of the coin's home spk (output 1)
    signal input homeLo;
    signal input salt;           // policy (private)
    signal input sighash[2];     // vh as two 128-bit limbs (high, low)
    signal output root;

    // 1. outputs_hash over both outputs
    component pb = BitsBE(64);
    pb.in <== pay;
    component chb = BitsBE(64);
    chb.in <== change;
    component hv = Sha256(128);                       // SHA256(u64be pay || u64be change)
    for (var i = 0; i < 64; i++) {
        hv.in[i] <== pb.out[i];
        hv.in[64 + i] <== chb.out[i];
    }
    component ab = DigestBits();
    ab.hi <== allowHi;
    ab.lo <== allowLo;
    component hb = DigestBits();
    hb.hi <== homeHi;
    hb.lo <== homeLo;
    component hs = Sha256(512);                       // SHA256(SHA256(spk0) || SHA256(spk1))
    for (var i = 0; i < 256; i++) {
        hs.in[i] <== ab.out[i];
        hs.in[256 + i] <== hb.out[i];
    }
    component ho = Sha256(512);
    for (var i = 0; i < 256; i++) {
        ho.in[i] <== hv.out[i];
        ho.in[256 + i] <== hs.out[i];
    }
    component vhHi = Num128();
    component vhLo = Num128();
    for (var i = 0; i < 128; i++) {
        vhHi.in[i] <== ho.out[i];
        vhLo.in[i] <== ho.out[128 + i];
    }
    vhHi.out === sighash[0];
    vhLo.out === sighash[1];

    // 2. pay <= cap (pay is range-checked by pb, cap here)
    component cb = Num2Bits(64);
    cb.in <== cap;
    component le = LessEqThan(64);
    le.in[0] <== pay;
    le.in[1] <== cap;
    le.out === 1;

    // 5. the policy commitment (3. and 4. are the digests used in 1.), and the bound public signal
    component c = Poseidon(6);
    c.inputs[0] <== cap;
    c.inputs[1] <== allowHi;
    c.inputs[2] <== allowLo;
    c.inputs[3] <== homeHi;
    c.inputs[4] <== homeLo;
    c.inputs[5] <== salt;

    component m = PublicMerkleRoot(1);
    m.sighash[0] <== sighash[0];
    m.sighash[1] <== sighash[1];
    m.values[0] <== c.out;
    root <== m.root;
}

component main = ChangePolicy();
