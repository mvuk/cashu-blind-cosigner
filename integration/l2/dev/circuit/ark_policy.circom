pragma circom 2.0.2;

// simplicityos-zk integration: Level 2 for REAL Bark arkoor transactions (regtest), derived from
// level2-blind/nested/circuit/nested_policy.circom. Changes:
//   - the hidden tx is Bark's: version 3, outputs [(value, OP_1 <outKey>), (0, P2A 51024e73)];
//   - stage: Kreq (written by the co-signer) = the checkpoint output key the stage-1 tx must pay, or 0 for
//     the arkoor stage, where outKey must be the policy's allowed key;
//   - S is the co-signer's per-program key S = sigma*(K + T*G) (non-hardened BIP32 from its root key K);
//     the circuit pins K (ktable) and sigma (in the blind view); T*beta is folded into alpha by the prover.
// Original header follows.
// Level 2, nested: predicate blind Schnorr for a co-signer S inside Bark's KeyAgg(KeyAgg(U,S),A) + taproot tweak,
// next to a stock, non-blind Ark server A. Private-b variant (projects/15-blind-cosigner/DESIGN.md §3.2).
// The co-signer signs  s = r1 + b_S r2 + c x  and sees neither the transaction nor m. This proof convinces it
// that c is well formed for a HIDDEN transaction that satisfies the (also hidden, salted) policy:
//
//   m    = BIP341 key-path sighash of the hidden tx (one input, one output: value to OP_1 <key>)
//   pol  = value <= cap  and  key = allowed key;   C = Poseidon(cap, keyHi, keyLo, salt)
//   Com  = Poseidon(mHi, mLo, beta[0..3], rho)                    (b_S = H(R_S1 ‖ R_S2 ‖ Com), co-signer side)
//   R    = R_S* + alpha*G + beta*S + W                            (W: captaind's effective nonce, on the curve)
//   nf   = +1 if R.y even, else -1
//   e    = H_BIP340/challenge(R.x ‖ Qx ‖ m)
//   s_A*G = nf*W + (e*lamA mod n)*A                               (captaind's BIP327 partial for this R, Q, m)
//   c    = nf*lamS*e + beta  mod n
//
// Public signal: the Merkle root of [leaf0, C], leaf0 = outputs_hash of the BLIND VIEW the OS core builds:
// one 0-sat output, OP_RETURN OP_PUSHDATA1 224 <c><R_S*x><R_S*y><Com><Qx><lamS><lamA>.
// Fixed-base multiplications only: G (circom-ecdsa), S (../../circuit/xtable.circom), A (atable.circom).
include "public_merkle.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";
include "ecdsa.circom";
include "bigint.circom";
include "secp256k1.circom";
include "ktable.circom";
include "atable.circom";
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

template LEBytesBits(nbytes) {
    signal input in;
    signal output out[8 * nbytes];
    component b = Num2Bits(8 * nbytes);
    b.in <== in;
    for (var byte = 0; byte < nbytes; byte++)
        for (var j = 0; j < 8; j++) out[8 * byte + j] <== b.out[8 * byte + (7 - j)];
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

// out = sel ? b : a, limb-wise (sel must be a bit)
template Select4() {
    signal input sel;
    signal input a[4];
    signal input b[4];
    signal output out[4];
    for (var i = 0; i < 4; i++) out[i] <== a[i] + sel * (b[i] - a[i]);
}

template ArkPolicy() {
    // the hidden transaction
    signal input value;
    signal input outKey[2];
    signal input allowKey[2];
    signal input locktime;
    signal input shaPrevouts[2];
    signal input shaAmounts[2];
    signal input shaSpks[2];
    signal input shaSeqs[2];
    // the policy (private)
    signal input cap;
    signal input salt;
    // the blinding and the session (private)
    signal input beta[4];
    signal input rho;
    signal input alpha[4];           // alpha* = alpha + the user's own effective MuSig2 nonce
    signal input W[2][4];            // captaind's effective nonce R_A1 + b R_A2
    signal input nfOdd;              // 1 if R has odd y (nf = -1)
    signal input sA[4];              // captaind's partial signature
    // bound through the blind view (the co-signer writes these itself)
    signal input c[4];
    signal input Rs[2][4];           // R_S* = R_S1 + b_S R_S2
    signal input Qx[4];              // the coin's output key
    signal input lamS[4];            // g*gacc*a_S*a_C
    signal input lamA[4];            // g*gacc*a_A
    signal input Kreq[4];            // stage 1: the checkpoint key the output must pay; 0 at stage 2
    signal input sigma;              // 1 if S = -(K + T*G)
    signal output root;

    var nL[4] = secp_n_limbs();
    var pL[4] = secp_p_limbs();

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
    C.inputs[1] <== allowKey[0];
    C.inputs[2] <== allowKey[1];
    C.inputs[3] <== salt;

    // ---- stage: outKey == (Kreq != 0 ? Kreq : allowKey)
    component kreqBits = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) kreqBits.in[i] <== Kreq[i];
    component kz = IsZero();
    kz.in <== Kreq[0] + Kreq[1] + Kreq[2] + Kreq[3];
    signal stage1;
    stage1 <== 1 - kz.out;
    component kb = HiLoBits();
    kb.hi <== outKey[0];
    kb.lo <== outKey[1];
    component ab = HiLoBits();
    ab.hi <== allowKey[0];
    ab.lo <== allowKey[1];
    signal want[256];
    for (var i = 0; i < 256; i++) {
        want[i] <== ab.out[i] + stage1 * (kreqBits.out[i] - ab.out[i]);
        kb.out[i] === want[i];
    }
    sigma * (sigma - 1) === 0;

    // ---- sha_outputs = SHA256(u64le value || 22 51 20 outKey || u64le 0 || 04 51 02 4e 73)   (Bark: payment + P2A)
    component vle = LEBytesBits(8);
    vle.in <== value;
    component hOut = Sha256(8 * 56);
    for (var i = 0; i < 64; i++) hOut.in[i] <== vle.out[i];
    var hdr[3] = [0x22, 0x51, 0x20];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hOut.in[64 + 8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) hOut.in[88 + i] <== kb.out[i];
    var tail[13] = [0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x51, 0x02, 0x4e, 0x73];
    for (var b = 0; b < 13; b++) for (var j = 0; j < 8; j++) hOut.in[344 + 8 * b + j] <== (tail[b] >> (7 - j)) & 1;

    // ---- m = TapSighash (as level2-blind)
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
    var pre[6] = [0x00, 0x00, 0x03, 0x00, 0x00, 0x00];
    for (var b = 0; b < 6; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (pre[b] >> (7 - j)) & 1;
    off += 48;
    for (var i = 0; i < 32; i++) hM.in[off + i] <== lt.out[i];
    off += 32;
    for (var k = 0; k < 4; k++) { for (var i = 0; i < 256; i++) hM.in[off + i] <== d[k].out[i]; off += 256; }
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hOut.out[i];
    off += 256;
    for (var i = 0; i < 40; i++) hM.in[off + i] <== 0;
    off += 40;
    assert(off == 8 * 239);

    // ---- Com = Poseidon(mHi, mLo, beta, rho)
    component mHi = Num128BE();
    component mLo = Num128BE();
    for (var i = 0; i < 128; i++) { mHi.in[i] <== hM.out[i]; mLo.in[i] <== hM.out[128 + i]; }
    component com = Poseidon(7);
    com.inputs[0] <== mHi.out;
    com.inputs[1] <== mLo.out;
    for (var i = 0; i < 4; i++) com.inputs[2 + i] <== beta[i];
    com.inputs[6] <== rho;

    // ---- R = R_S* + alpha*G + beta*S + W, with W a checked curve point
    component wx = CheckInRangeSecp256k1();
    component wy = CheckInRangeSecp256k1();
    component won = Secp256k1PointOnCurve();
    for (var i = 0; i < 4; i++) {
        wx.in[i] <== W[0][i]; wy.in[i] <== W[1][i];
        won.x[i] <== W[0][i]; won.y[i] <== W[1][i];
    }
    component aG = ECDSAPrivToPub(64, 4);
    component bS = FixedBaseMulX(64, 4);
    for (var i = 0; i < 4; i++) { aG.privkey[i] <== alpha[i]; bS.privkey[i] <== beta[i]; }
    component s1 = Secp256k1AddUnequal(64, 4);
    component s2 = Secp256k1AddUnequal(64, 4);
    component s3 = Secp256k1AddUnequal(64, 4);
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) {
        s1.a[l][i] <== Rs[l][i];       s1.b[l][i] <== aG.pubkey[l][i];
    }
    // beta*S = sigma ? -(beta*K) : beta*K   (the T part is in alpha)
    component negBy = BigSub(64, 4);
    for (var i = 0; i < 4; i++) { negBy.a[i] <== pL[i]; negBy.b[i] <== bS.pubkey[1][i]; }
    negBy.underflow === 0;
    component bsy = Select4();
    bsy.sel <== sigma;
    for (var i = 0; i < 4; i++) { bsy.a[i] <== bS.pubkey[1][i]; bsy.b[i] <== negBy.out[i]; }
    for (var i = 0; i < 4; i++) {
        s2.a[0][i] <== s1.out[0][i];   s2.b[0][i] <== bS.pubkey[0][i];
        s2.a[1][i] <== s1.out[1][i];   s2.b[1][i] <== bsy.out[i];
    }
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) {
        s3.a[l][i] <== s2.out[l][i];   s3.b[l][i] <== W[l][i];
    }
    // nf: the parity of R
    component ry = Num2Bits(64);
    ry.in <== s3.out[1][0];
    ry.out[0] === nfOdd;

    // ---- e = H_BIP340/challenge(R.x || Qx || m)
    component rx = LimbsToBitsBE();
    component qx = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { rx.in[i] <== s3.out[0][i]; qx.in[i] <== Qx[i]; }
    component hE = Sha256(8 * 160);
    var chTag[256] = bip340_challenge_tag_bits();
    for (var i = 0; i < 256; i++) {
        hE.in[i] <== chTag[i];
        hE.in[256 + i] <== chTag[i];
        hE.in[512 + i] <== rx.out[i];
        hE.in[768 + i] <== qx.out[i];
        hE.in[1024 + i] <== hM.out[i];
    }
    component eL = BitsBEToLimbs();
    for (var i = 0; i < 256; i++) eL.in[i] <== hE.out[i];

    // ---- c = nf*lamS*e + beta mod n
    component lsb = LimbsToBitsBE();          // range-checks lamS (also hashed into the view below)
    for (var i = 0; i < 4; i++) lsb.in[i] <== lamS[i];
    component negLam = BigSub(64, 4);
    for (var i = 0; i < 4; i++) { negLam.a[i] <== nL[i]; negLam.b[i] <== lamS[i]; }
    negLam.underflow === 0;
    component lamEff = Select4();
    lamEff.sel <== nfOdd;
    for (var i = 0; i < 4; i++) { lamEff.a[i] <== lamS[i]; lamEff.b[i] <== negLam.out[i]; }
    component t = BigMultModP(64, 4);
    for (var i = 0; i < 4; i++) { t.a[i] <== lamEff.out[i]; t.b[i] <== eL.out[i]; t.p[i] <== nL[i]; }
    component sum = BigAdd(64, 4);
    for (var i = 0; i < 4; i++) { sum.a[i] <== t.out[i]; sum.b[i] <== beta[i]; }
    component md = BigMod(64, 4);
    for (var i = 0; i < 5; i++) md.a[i] <== sum.out[i];
    for (var i = 5; i < 8; i++) md.a[i] <== 0;
    for (var i = 0; i < 4; i++) md.b[i] <== nL[i];
    for (var i = 0; i < 4; i++) md.mod[i] === c[i];

    // ---- captaind's partial: sA*G == nf*W + (e*lamA mod n)*A
    component lab = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) lab.in[i] <== lamA[i];
    component K = BigMultModP(64, 4);
    for (var i = 0; i < 4; i++) { K.a[i] <== eL.out[i]; K.b[i] <== lamA[i]; K.p[i] <== nL[i]; }
    component KA = FixedBaseMulA(64, 4);
    for (var i = 0; i < 4; i++) KA.privkey[i] <== K.out[i];
    component sAG = ECDSAPrivToPub(64, 4);
    for (var i = 0; i < 4; i++) sAG.privkey[i] <== sA[i];
    component negWy = BigSub(64, 4);
    for (var i = 0; i < 4; i++) { negWy.a[i] <== pL[i]; negWy.b[i] <== W[1][i]; }
    negWy.underflow === 0;
    component wn = Select4();
    wn.sel <== nfOdd;
    for (var i = 0; i < 4; i++) { wn.a[i] <== W[1][i]; wn.b[i] <== negWy.out[i]; }
    component chk = Secp256k1AddUnequal(64, 4);
    for (var i = 0; i < 4; i++) {
        chk.a[0][i] <== W[0][i];  chk.a[1][i] <== wn.out[i];
        chk.b[0][i] <== KA.pubkey[0][i];  chk.b[1][i] <== KA.pubkey[1][i];
    }
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) chk.out[l][i] === sAG.pubkey[l][i];

    // ---- leaf0 = outputs_hash(blind view) = SHA(H0 || SHA(SHA(spk))),
    //      spk = 6a 4c e0 <c><Rs.x><Rs.y><Com><Qx><lamS><lamA>   (227 bytes)
    component cbits = LimbsToBitsBE();
    component rsx = LimbsToBitsBE();
    component rsy = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { cbits.in[i] <== c[i]; rsx.in[i] <== Rs[0][i]; rsy.in[i] <== Rs[1][i]; }
    component comb = Num2Bits_strict();
    comb.in <== com.out;
    component hS = Sha256(8 * 261);
    var op[4] = [0x6a, 0x4d, 0x01, 0x01];
    for (var b = 0; b < 4; b++) for (var j = 0; j < 8; j++) hS.in[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        hS.in[32 + i] <== cbits.out[i];
        hS.in[288 + i] <== rsx.out[i];
        hS.in[544 + i] <== rsy.out[i];
        hS.in[800 + i] <== (i < 2) ? 0 : comb.out[255 - i];
        hS.in[1056 + i] <== qx.out[i];
        hS.in[1312 + i] <== lsb.out[i];
        hS.in[1568 + i] <== lab.out[i];
        hS.in[1824 + i] <== kreqBits.out[i];
    }
    for (var j = 0; j < 7; j++) hS.in[2080 + j] <== 0;
    hS.in[2087] <== sigma;
    component hSS = Sha256(256);
    for (var i = 0; i < 256; i++) hSS.in[i] <== hS.out[i];
    component hV = Sha256(512);
    var h0[256] = sha256_u64be_zero_bits();
    for (var i = 0; i < 256; i++) { hV.in[i] <== h0[i]; hV.in[256 + i] <== hSS.out[i]; }
    component vhHi = Num128BE();
    component vhLo = Num128BE();
    for (var i = 0; i < 128; i++) { vhHi.in[i] <== hV.out[i]; vhLo.in[i] <== hV.out[128 + i]; }

    component mr = PublicMerkleRoot(1);
    mr.sighash[0] <== vhHi.out;
    mr.sighash[1] <== vhLo.out;
    mr.values[0] <== C.out;
    root <== mr.root;
}

component main = ArkPolicy();
