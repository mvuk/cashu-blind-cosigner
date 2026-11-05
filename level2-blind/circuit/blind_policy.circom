pragma circom 2.0.2;

// Level 2: predicate blind Schnorr. The co-signer signs a blinded challenge c and sees neither the
// transaction nor the message. This proof convinces it that c is well formed for a HIDDEN transaction that
// satisfies the (also hidden, salted) policy:
//
//   m   = BIP341 key-path sighash of the hidden tx (one input, one output: value to OP_1 <key>)
//   pol = value <= cap  and  key = allowed key;  C = Poseidon(cap, keyHi, keyLo, salt)
//   R'  = R + alpha*G + beta*X,   R'.y even
//   e   = H_BIP340/challenge(R'x, Xx, m) mod n
//   c   = e + beta mod n
//
// Public signal: the Merkle root of [leaf0, C] (public_merkle.circom), where leaf0 = outputs_hash of the
// BLIND VIEW, the transaction the OS core hands the engine: one output of 0 sat to
// OP_RETURN OP_PUSHDATA1 96 <c><Rx><Ry>. So the engine's outputs_hash jet ties the proof to this session's
// c and to the co-signer's own nonce R, and the program pins C. X (the co-signer key) is a constant.
include "public_merkle.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";
include "../../vendor/circom-ecdsa/circuits/ecdsa.circom";
include "../../vendor/circom-ecdsa/circuits/bigint.circom";
include "xtable.circom";
include "constants.circom";

// 4 x 64-bit little-endian limbs -> 256 bits, most significant first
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

// 256 bits, most significant first -> 4 x 64-bit little-endian limbs
template BitsBEToLimbs() {
    signal input in[256];
    signal output out[4];
    for (var i = 0; i < 4; i++) {
        var acc = 0;
        for (var j = 0; j < 64; j++) acc += in[(3 - i) * 64 + (63 - j)] * (1 << j);
        out[i] <== acc;
    }
}

// a number < 2^nbits -> its bytes little-endian, each byte's bits most significant first
template LEBytesBits(nbytes) {
    signal input in;
    signal output out[8 * nbytes];
    component b = Num2Bits(8 * nbytes);
    b.in <== in;
    for (var byte = 0; byte < nbytes; byte++)
        for (var j = 0; j < 8; j++) out[8 * byte + j] <== b.out[8 * byte + (7 - j)];
}

// two 128-bit field elements (high, low) -> 256 bits, most significant first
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

template BlindPolicy() {
    // the hidden transaction
    signal input value;              // its one output's value
    signal input key[2];             // its one output's P2TR key (hi, lo 128 bits)
    signal input locktime;
    signal input shaPrevouts[2];     // BIP341 input-side digests (hi, lo), private
    signal input shaAmounts[2];
    signal input shaSpks[2];
    signal input shaSeqs[2];
    // the policy (private)
    signal input cap;
    signal input salt;
    // the blinding (private) and the session (R is the co-signer's nonce; it is in the blind view)
    signal input alpha[4];
    signal input beta[4];
    signal input R[2][4];
    signal input c[4];               // the blinded challenge (also in the blind view)
    signal output root;

    // ---- the policy and its commitment
    component vb = Num2Bits(64);
    vb.in <== value;
    component cb = Num2Bits(64);
    cb.in <== cap;
    component le = LessEqThan(64);
    le.in[0] <== value;
    le.in[1] <== cap;
    le.out === 1;
    component C = Poseidon(4);
    C.inputs[0] <== cap;
    C.inputs[1] <== key[0];
    C.inputs[2] <== key[1];
    C.inputs[3] <== salt;

    // ---- sha_outputs = SHA256(u64le value || 0x22 || 0x51 0x20 || key)    43 bytes
    component vle = LEBytesBits(8);
    vle.in <== value;
    component kb = HiLoBits();
    kb.hi <== key[0];
    kb.lo <== key[1];
    component hOut = Sha256(8 * 43);
    for (var i = 0; i < 64; i++) hOut.in[i] <== vle.out[i];
    var hdr[3] = [0x22, 0x51, 0x20];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hOut.in[64 + 8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) hOut.in[88 + i] <== kb.out[i];

    // ---- m = TapSighash: tag || tag || 00 00 || version 2 (LE) || locktime (LE) || 4 input digests
    //      || sha_outputs || 00 || input index 0 (LE)        64 + 175 = 239 bytes
    component lt = LEBytesBits(4);
    lt.in <== locktime;
    component d[4];
    d[0] = HiLoBits(); d[0].hi <== shaPrevouts[0]; d[0].lo <== shaPrevouts[1];
    d[1] = HiLoBits(); d[1].hi <== shaAmounts[0];  d[1].lo <== shaAmounts[1];
    d[2] = HiLoBits(); d[2].hi <== shaSpks[0];     d[2].lo <== shaSpks[1];
    d[3] = HiLoBits(); d[3].hi <== shaSeqs[0];     d[3].lo <== shaSeqs[1];
    component hM = Sha256(8 * 239);
    var tsTag[256] = tap_sighash_tag_bits();
    for (var i = 0; i < 256; i++) { hM.in[i] <== tsTag[i]; hM.in[256 + i] <== tsTag[i]; }
    var off = 512;
    var pre[6] = [0x00, 0x00, 0x02, 0x00, 0x00, 0x00];      // epoch, hash type, version 2 LE
    for (var b = 0; b < 6; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (pre[b] >> (7 - j)) & 1;
    off += 48;
    for (var i = 0; i < 32; i++) hM.in[off + i] <== lt.out[i];
    off += 32;
    for (var k = 0; k < 4; k++) { for (var i = 0; i < 256; i++) hM.in[off + i] <== d[k].out[i]; off += 256; }
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hOut.out[i];
    off += 256;
    for (var i = 0; i < 40; i++) hM.in[off + i] <== 0;          // spend type 0, input index 0
    off += 40;
    assert(off == 8 * 239);

    // ---- R' = R + alpha*G + beta*X, with even y
    component aG = ECDSAPrivToPub(64, 4);
    component bX = FixedBaseMulX(64, 4);
    for (var i = 0; i < 4; i++) { aG.privkey[i] <== alpha[i]; bX.privkey[i] <== beta[i]; }
    component s1 = Secp256k1AddUnequal(64, 4);
    component s2 = Secp256k1AddUnequal(64, 4);
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) {
        s1.a[l][i] <== R[l][i];
        s1.b[l][i] <== aG.pubkey[l][i];
    }
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) {
        s2.a[l][i] <== s1.out[l][i];
        s2.b[l][i] <== bX.pubkey[l][i];
    }
    component ry = Num2Bits(64);
    ry.in <== s2.out[1][0];
    ry.out[0] === 0;

    // ---- e = H_BIP340/challenge(R'x || Xx || m)     64 + 96 = 160 bytes
    component rpx = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) rpx.in[i] <== s2.out[0][i];
    component hE = Sha256(8 * 160);
    var chTag[256] = bip340_challenge_tag_bits();
    var xx[256] = cosigner_x_bits();
    for (var i = 0; i < 256; i++) {
        hE.in[i] <== chTag[i];
        hE.in[256 + i] <== chTag[i];
        hE.in[512 + i] <== rpx.out[i];
        hE.in[768 + i] <== xx[i];
        hE.in[1024 + i] <== hM.out[i];
    }

    // ---- c = (e + beta) mod n
    component eL = BitsBEToLimbs();
    for (var i = 0; i < 256; i++) eL.in[i] <== hE.out[i];
    component sum = BigAdd(64, 4);
    for (var i = 0; i < 4; i++) { sum.a[i] <== eL.out[i]; sum.b[i] <== beta[i]; }
    component md = BigMod(64, 4);
    var nL[4] = secp_n_limbs();
    for (var i = 0; i < 5; i++) md.a[i] <== sum.out[i];
    for (var i = 5; i < 8; i++) md.a[i] <== 0;
    for (var i = 0; i < 4; i++) md.b[i] <== nL[i];
    for (var i = 0; i < 4; i++) md.mod[i] === c[i];

    // ---- leaf0 = outputs_hash(blind view) = SHA(H0 || SHA(SHA(spk))),  spk = 6a 4c 60 <c><Rx><Ry> (99 B)
    component cbits = LimbsToBitsBE();
    component rxb = LimbsToBitsBE();
    component ryb = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { cbits.in[i] <== c[i]; rxb.in[i] <== R[0][i]; ryb.in[i] <== R[1][i]; }
    component hS = Sha256(8 * 99);
    var op[3] = [0x6a, 0x4c, 0x60];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hS.in[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) { hS.in[24 + i] <== cbits.out[i]; hS.in[280 + i] <== rxb.out[i]; hS.in[536 + i] <== ryb.out[i]; }
    component hSS = Sha256(256);
    for (var i = 0; i < 256; i++) hSS.in[i] <== hS.out[i];
    component hV = Sha256(512);
    var h0[256] = sha256_u64be_zero_bits();
    for (var i = 0; i < 256; i++) { hV.in[i] <== h0[i]; hV.in[256 + i] <== hSS.out[i]; }
    component vhHi = Num128BE();
    component vhLo = Num128BE();
    for (var i = 0; i < 128; i++) { vhHi.in[i] <== hV.out[i]; vhLo.in[i] <== hV.out[128 + i]; }

    // ---- the bound public signal: root of [leaf0, C]
    component m = PublicMerkleRoot(1);
    m.sighash[0] <== vhHi.out;
    m.sighash[1] <== vhLo.out;
    m.values[0] <== C.out;
    root <== m.root;
}

component main = BlindPolicy();
