pragma circom 2.0.0;

// Level 1: ONE universal policy circuit, so every coin runs the same verifier (one verifying key) and the
// co-signer cannot tell apps apart. The app's policy is private; only its salted commitment C is public,
// and the program pins C as a constant (GROTH_PIN_SIBLINGS), so a spender cannot swap in a policy of
// their own.
//
// Statement, for a spend with ONE output (value, spk):
//   1. outputs_hash(value, spk) = vh                 -- the payment the co-signer signs (Bitcoin env)
//   2. value <= cap                                    -- policy: per-spend cap
//   3. SHA-256(spk) = allow                            -- policy: the only allowed destination
//   4. C = Poseidon(cap, allowHi, allowLo, salt)       -- the policy's salted commitment
//   public signal: root of the Merkle tree [vh, C] (public_merkle.circom)
//
// outputs_hash (libsimplicity bitcoin/env.c) = SHA256( SHA256(u64be value) || SHA256( SHA256(spk) ) ).
include "public_merkle.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";

// bits MSB-first (circomlib Sha256 message order) of an n-bit number
template BitsBE(n) {
    signal input in;
    signal output out[n];
    component b = Num2Bits(n);
    b.in <== in;
    for (var i = 0; i < n; i++) out[i] <== b.out[n - 1 - i];
}

// the number of 128 bits, MSB-first
template Num128() {
    signal input in[128];
    signal output out;
    var acc = 0;
    for (var i = 0; i < 128; i++) acc += in[i] * (1 << (127 - i));
    out <== acc;
}

template UniversalPolicy(SPK) {
    signal input value;          // the output's value, sat
    signal input spk[SPK];       // the output's scriptPubKey, bytes
    signal input cap;            // policy (private)
    signal input allowHi;        // policy (private): SHA-256 of the allowed spk, high 128 bits
    signal input allowLo;        //                                            low 128 bits
    signal input salt;           // policy (private)
    signal input sighash[2];     // vh as two 128-bit limbs (high, low)
    signal output root;

    // 1. outputs_hash
    component vb = BitsBE(64);
    vb.in <== value;
    component hv = Sha256(64);
    for (var i = 0; i < 64; i++) hv.in[i] <== vb.out[i];

    component sb[SPK];
    component hs = Sha256(8 * SPK);
    for (var j = 0; j < SPK; j++) {
        sb[j] = BitsBE(8);
        sb[j].in <== spk[j];
        for (var k = 0; k < 8; k++) hs.in[8 * j + k] <== sb[j].out[k];
    }
    component hss = Sha256(256);
    for (var i = 0; i < 256; i++) hss.in[i] <== hs.out[i];

    component ho = Sha256(512);
    for (var i = 0; i < 256; i++) {
        ho.in[i] <== hv.out[i];
        ho.in[256 + i] <== hss.out[i];
    }
    component vhHi = Num128();
    component vhLo = Num128();
    for (var i = 0; i < 128; i++) {
        vhHi.in[i] <== ho.out[i];
        vhLo.in[i] <== ho.out[128 + i];
    }
    vhHi.out === sighash[0];
    vhLo.out === sighash[1];

    // 2. value <= cap (both 64-bit)
    component cb = Num2Bits(64);
    cb.in <== cap;
    component le = LessEqThan(64);
    le.in[0] <== value;
    le.in[1] <== cap;
    le.out === 1;

    // 3. SHA-256(spk) = allow
    component aHi = Num128();
    component aLo = Num128();
    for (var i = 0; i < 128; i++) {
        aHi.in[i] <== hs.out[i];
        aLo.in[i] <== hs.out[128 + i];
    }
    aHi.out === allowHi;
    aLo.out === allowLo;

    // 4. the policy commitment, and the bound public signal
    component c = Poseidon(4);
    c.inputs[0] <== cap;
    c.inputs[1] <== allowHi;
    c.inputs[2] <== allowLo;
    c.inputs[3] <== salt;

    component m = PublicMerkleRoot(1);
    m.sighash[0] <== sighash[0];
    m.sighash[1] <== sighash[1];
    m.values[0] <== c.out;
    root <== m.root;
}

component main = UniversalPolicy(34);   // P2TR: OP_1 <32-byte key>
