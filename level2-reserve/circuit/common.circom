pragma circom 2.0.2;
// Shared templates of the blind reserve circuits (copied verbatim from reserve.circom).
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";
include "../../vendor/circom-ecdsa/circuits/ecdsa.circom";
include "../../vendor/circom-ecdsa/circuits/bigint.circom";
include "xtable.circom";
include "constants.circom";

template LimbsToBitsBE() {
    signal input in[4];
    signal output out[256];
    component b[4];
    for (var i = 0; i < 4; i++) {
        b[i] = Num2Bits(64);
        b[i].in <== in[i];
        for (var j = 0; j < 64; j++) out[(3 - i) * 64 + (63 - j)] <== b[i].out[j];
    }
}

template BitsBEToLimbs() {
    signal input in[256];
    signal output out[4];
    for (var i = 0; i < 4; i++) {
        var acc = 0;
        for (var j = 0; j < 64; j++) acc += in[(3 - i) * 64 + (63 - j)] * (1 << j);
        out[i] <== acc;
    }
}

// a number < 2^(8 nbytes) -> its bytes little-endian, each byte's bits most significant first
template LEBytesBits(nbytes) {
    signal input in;
    signal output out[8 * nbytes];
    component b = Num2Bits(8 * nbytes);
    b.in <== in;
    for (var byte = 0; byte < nbytes; byte++)
        for (var j = 0; j < 8; j++) out[8 * byte + j] <== b.out[8 * byte + (7 - j)];
}

// a number < 2^(8 nbytes) -> its bytes big-endian, bits most significant first
template BEBytesBits(nbytes) {
    signal input in;
    signal output out[8 * nbytes];
    component b = Num2Bits(8 * nbytes);
    b.in <== in;
    for (var i = 0; i < 8 * nbytes; i++) out[i] <== b.out[8 * nbytes - 1 - i];
}

// a field element -> its 32-byte big-endian encoding as bits (canonical: strict decomposition)
template FieldBitsBE() {
    signal input in;
    signal output out[256];
    component b = Num2Bits_strict();
    b.in <== in;
    out[0] <== 0;
    out[1] <== 0;
    for (var i = 0; i < 254; i++) out[2 + i] <== b.out[253 - i];
}

template HiLoBits() {
    signal input hi;
    signal input lo;
    signal output out[256];
    component h = Num2Bits(128);
    component l = Num2Bits(128);
    h.in <== hi;
    l.in <== lo;
    for (var j = 0; j < 128; j++) {
        out[j] <== h.out[127 - j];
        out[128 + j] <== l.out[127 - j];
    }
}

template Num128BE() {
    signal input in[128];
    signal output out;
    var acc = 0;
    for (var i = 0; i < 128; i++) acc += in[i] * (1 << (127 - i));
    out <== acc;
}

// one BIP341 output: u64le value || 0x22 0x51 0x20 || key    (43 bytes)
template P2TROutputBits() {
    signal input value;
    signal input key[2];
    signal output out[344];
    component v = LEBytesBits(8);
    v.in <== value;
    component k = HiLoBits();
    k.hi <== key[0];
    k.lo <== key[1];
    for (var i = 0; i < 64; i++) out[i] <== v.out[i];
    var hdr[3] = [0x22, 0x51, 0x20];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) out[64 + 8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) out[88 + i] <== k.out[i];
}

