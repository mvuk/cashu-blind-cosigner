pragma circom 2.0.0;

// 08 blind co-signing: the SHA-256 half of the user's well-formedness proof (SKELETON, measurement only).
//
// What a full proof would show (predicate blind Schnorr, Fuchsbauer-Wolf style):
//   (1) m = BIP341 TapSighash of a tx whose outputs satisfy policy P            <- wired here (SHA-256)
//   (2) e = int(tagged_hash("BIP0340/challenge", R'x || Qx || m)) mod n         <- hash wired; mod n omitted
//   (3) R' = R_agg + alpha*G + beta*A_S  (A_S = a_S * X_S, the co-signer's key-agg-weighted key)
//                                                                               <- NOT wired: secp256k1 in BN254,
//                                                                                  costed from circom-ecdsa (README)
//   (4) c = e + beta mod n, c public (what the co-signer signs: s_S = k_S + c * a_S * x_S)  <- NOT wired
//   (5) MuSig2 nonce coefficient b = H_non(aggnonce, Q, m) honest (2 SHA calls)              <- NOT wired
// Public here: the challenge-hash bits as a stand-in for c. vh is deliberately NOT public: hiding the
// payment from the co-signer is the whole point, so the binding is to c (and the co-signer's session
// nonce R_S), not to vh.
// Parameters: 1-input key-path spend, SIGHASH_DEFAULT, 2 P2TR outputs; P = "output 0 value <= CAP".
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "tags.circom";

template BlindChallenge(CAP) {
    // outputs: 2 x (u64le value || 0x22 || 0x5120 || 32-byte key) = 2 x 43 bytes
    signal input value[2];
    signal input outkey[2][256];       // bits, message order
    // rest of the BIP341 SigMsg, private (hides which coin): version, locktime, 4 inner hashes, input index
    signal input pre[64 + 1024];      // version(4) || locktime(4) || sha_prevouts..sha_sequences (128 bytes), bits
    signal input idx[32];              // input_index u32le, bits
    signal input Rx[256];              // R'x (blinded aggregate nonce), bits
    signal input Qx[256];              // aggregate output key, bits
    signal output e[2];               // challenge hash as two 128-bit limbs (stand-in for public c)

    // policy P: value[0] <= CAP
    component le = LessEqThan(64); le.in[0] <== value[0]; le.in[1] <== CAP; le.out === 1;

    // sha_outputs
    component so = Sha256(2 * 43 * 8);
    component vb[2];
    for (var o = 0; o < 2; o++) {
        vb[o] = Num2Bits(64); vb[o].in <== value[o];
        var base = o * 43 * 8;
        for (var B = 0; B < 8; B++) for (var i = 0; i < 8; i++) so.in[base + 8 * B + i] <== vb[o].out[8 * B + 7 - i];  // LE bytes
        var pfx = 0x225120;
        for (var i = 0; i < 24; i++) so.in[base + 64 + i] <== (pfx >> (23 - i)) & 1;
        for (var i = 0; i < 256; i++) so.in[base + 88 + i] <== outkey[o][i];
    }

    // TapSighash = sha256(tag || tag || 0x00 || 0x00 || pre || sha_outputs || 0x00 || idx)
    var L = 64 + 2 + 8 + 128 + 32 + 1 + 4;   // 239 bytes
    component sh = Sha256(L * 8);
    var p = 0;
    for (var t = 0; t < 2; t++) for (var i = 0; i < 256; i++) { sh.in[p] <== tag_tapsighash(i); p++; }
    for (var i = 0; i < 16; i++) { sh.in[p] <== 0; p++; }                    // epoch, hash_type
    for (var i = 0; i < 64 + 1024; i++) { sh.in[p] <== pre[i]; p++; }
    for (var i = 0; i < 256; i++) { sh.in[p] <== so.out[i]; p++; }
    for (var i = 0; i < 8; i++) { sh.in[p] <== 0; p++; }                     // spend_type 0 (key path, no annex)
    for (var i = 0; i < 32; i++) { sh.in[p] <== idx[i]; p++; }

    // e = sha256(tagC || tagC || R'x || Qx || m)
    component ch = Sha256((64 + 96) * 8);
    var q = 0;
    for (var t = 0; t < 2; t++) for (var i = 0; i < 256; i++) { ch.in[q] <== tag_challenge(i); q++; }
    for (var i = 0; i < 256; i++) { ch.in[q] <== Rx[i]; q++; }
    for (var i = 0; i < 256; i++) { ch.in[q] <== Qx[i]; q++; }
    for (var i = 0; i < 256; i++) { ch.in[q] <== sh.out[i]; q++; }
    component hi = Bits2Num(128); component lo = Bits2Num(128);
    for (var i = 0; i < 128; i++) { hi.in[127 - i] <== ch.out[i]; lo.in[127 - i] <== ch.out[128 + i]; }
    e[0] <== hi.out; e[1] <== lo.out;
}

component main = BlindChallenge(100000);
