pragma circom 2.1.0;
// vh = SHA256( SHA256(be64(value_0) .. be64(value_{N-1})) || SHA256(spkh_0 .. spkh_{N-1}) )
// the RECUR logical-payment hash (cashu_reserve.rs view; bitcoin/env.c outputsHash shape) where
// spkh_i = SHA256(scriptPubKey_i).  Values u64; spkh as two 128-bit limbs (hi, lo).
// Bits in message order (bit 0 = MSB of byte 0), as circomlib Sha256 expects.
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";

template Limbs2Bits() {           // (hi, lo) 128-bit limbs -> 256 bits, message order
    signal input in[2];
    signal output out[256];
    component hi = Num2Bits(128);
    component lo = Num2Bits(128);
    hi.in <== in[0];
    lo.in <== in[1];
    for (var i = 0; i < 128; i++) {
        out[127 - i] <== hi.out[i];
        out[255 - i] <== lo.out[i];
    }
}

template Bits2Limbs() {           // 256 bits (message order) -> (hi, lo)
    signal input in[256];
    signal output out[2];
    var hi = 0; var lo = 0; var pw = 1;
    for (var i = 127; i >= 0; i--) {
        hi += in[i] * pw;
        lo += in[128 + i] * pw;
        pw = pw * 2;
    }
    out[0] <== hi;
    out[1] <== lo;
}

template VhFromOutputs(N) {
    signal input value[N];        // u64 each (range-checked here)
    signal input spkh[N][2];      // SHA256(scriptPubKey) limbs
    signal output vh[2];

    component vb[N];
    component sb[N];
    component hv = Sha256(64 * N);
    component hs = Sha256(256 * N);
    for (var i = 0; i < N; i++) {
        vb[i] = Num2Bits(64);
        vb[i].in <== value[i];
        for (var j = 0; j < 64; j++) {
            hv.in[64 * i + j] <== vb[i].out[63 - j];
        }
        sb[i] = Limbs2Bits();
        sb[i].in <== spkh[i];
        for (var j = 0; j < 256; j++) {
            hs.in[256 * i + j] <== sb[i].out[j];
        }
    }
    component ho = Sha256(512);
    for (var j = 0; j < 256; j++) {
        ho.in[j] <== hv.out[j];
        ho.in[256 + j] <== hs.out[j];
    }
    component l = Bits2Limbs();
    l.in <== ho.out;
    vh <== l.out;
}
