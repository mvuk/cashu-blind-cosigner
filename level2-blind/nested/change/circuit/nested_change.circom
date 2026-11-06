pragma circom 2.0.2;

// Level 2, nested, WITH CHANGE: nested_policy.circom (../../circuit) for a real payment with two outputs.
// The co-signer S signs  s = r1 + b_S r2 + c x  and sees neither the transaction nor m. The hidden tx spends the
// Bark coin (output key Q, in the blind view) and has exactly two outputs:
//
//   output 0   pay    sat to OP_1 <key>          key = the policy's allowed key
//   output 1   change sat to OP_1 <Qx>           the coin's OWN script (Qx is in the co-signer's blind view)
//
//   m    = BIP341 key-path sighash, with
//            sha_amounts      = SHA256(u64le inValue)                 computed here: inValue is the coin's value
//            sha_scriptpubkeys = SHA256(0x22 || 0x51 0x20 || Qx)      computed here from the view's Qx (input binding)
//            sha_outputs      = SHA256(u64le pay || 22 5120 key || u64le change || 22 5120 Qx)
//            sha_prevouts, sha_sequences, locktime: private
//   sum  = pay + change = inValue  (all 64-bit; Ark arkoor transactions carry no fee)
//   pol  = pay <= cap  and  key = allowed key;   C = Poseidon(cap, keyHi, keyLo, salt)   (as nested_policy)
//   Com, R, nf, e, captaind's partial, c, leaf0: exactly as nested_policy.circom
//
// BIP341 commits the signature to sha_amounts and sha_scriptpubkeys, so a signature made from this proof only
// verifies on a spend of a coin worth exactly inValue whose script is P2TR(Qx): the change cannot go anywhere
// but back to the coin's own script, the amounts must sum to the coin's real value, and (unlike
// nested_policy.circom, whose input digests are free) the proof cannot be used to sign a spend of a coin with
// another output key. Coins with the SAME Q (same U, S, A, exit delta) still share a script: the outpoint
// (sha_prevouts) stays private and free.
//
// Public signal: the Merkle root of [leaf0, C], leaf0 = outputs_hash of the BLIND VIEW (as nested_policy).
include "../../../circuit/public_merkle.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";
include "../../../../vendor/circom-ecdsa/circuits/ecdsa.circom";
include "../../../../vendor/circom-ecdsa/circuits/bigint.circom";
include "../../../../vendor/circom-ecdsa/circuits/secp256k1.circom";
include "../../../circuit/xtable.circom";
include "../../circuit/atable.circom";
include "../../circuit/constants.circom";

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

template NestedChange() {
    // the hidden transaction
    signal input pay;                // output 0: the payment
    signal input key[2];             //           to OP_1 <key> (hi, lo 128 bits)
    signal input change;             // output 1: the change, to OP_1 <Qx>
    signal input inValue;            // the coin's value (sha_amounts)
    signal input locktime;
    signal input shaPrevouts[2];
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
    signal output root;

    var nL[4] = secp_n_limbs();
    var pL[4] = secp_p_limbs();

    // ---- the amounts: 64-bit, pay <= cap, pay + change = inValue
    component vb = Num2Bits(64);
    vb.in <== pay;
    component chb = Num2Bits(64);
    chb.in <== change;
    component ivb = Num2Bits(64);
    ivb.in <== inValue;
    component cb = Num2Bits(64);
    cb.in <== cap;
    component le = LessEqThan(64);
    le.in[0] <== pay;
    le.in[1] <== cap;
    le.out === 1;
    pay + change === inValue;
    component C = Poseidon(4);
    C.inputs[0] <== cap;
    C.inputs[1] <== key[0];
    C.inputs[2] <== key[1];
    C.inputs[3] <== salt;

    // ---- the coin's output key Qx (bound through the blind view), as bits
    component qx = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) qx.in[i] <== Qx[i];

    // ---- sha_outputs = SHA256(u64le pay || 22 51 20 key || u64le change || 22 51 20 Qx)    86 bytes
    component ple = LEBytesBits(8);
    ple.in <== pay;
    component cle = LEBytesBits(8);
    cle.in <== change;
    component kb = HiLoBits();
    kb.hi <== key[0];
    kb.lo <== key[1];
    component hOut = Sha256(8 * 86);
    var hdr[3] = [0x22, 0x51, 0x20];
    for (var i = 0; i < 64; i++) hOut.in[i] <== ple.out[i];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hOut.in[64 + 8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) hOut.in[88 + i] <== kb.out[i];
    for (var i = 0; i < 64; i++) hOut.in[344 + i] <== cle.out[i];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hOut.in[408 + 8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) hOut.in[432 + i] <== qx.out[i];

    // ---- sha_amounts = SHA256(u64le inValue)     sha_scriptpubkeys = SHA256(22 51 20 Qx)
    component ile = LEBytesBits(8);
    ile.in <== inValue;
    component hAmt = Sha256(64);
    for (var i = 0; i < 64; i++) hAmt.in[i] <== ile.out[i];
    component hSpk = Sha256(8 * 35);
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hSpk.in[8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) hSpk.in[24 + i] <== qx.out[i];

    // ---- m = TapSighash (as level2-blind), with the computed sha_amounts and sha_scriptpubkeys
    component lt = LEBytesBits(4);
    lt.in <== locktime;
    component dP = HiLoBits(); dP.hi <== shaPrevouts[0]; dP.lo <== shaPrevouts[1];
    component dS = HiLoBits(); dS.hi <== shaSeqs[0];     dS.lo <== shaSeqs[1];
    component hM = Sha256(8 * 239);
    var tsTag[256] = tap_sighash_tag_bits();
    for (var i = 0; i < 256; i++) { hM.in[i] <== tsTag[i]; hM.in[256 + i] <== tsTag[i]; }
    var off = 512;
    var pre[6] = [0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
    for (var b = 0; b < 6; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (pre[b] >> (7 - j)) & 1;
    off += 48;
    for (var i = 0; i < 32; i++) hM.in[off + i] <== lt.out[i];
    off += 32;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== dP.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hAmt.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hSpk.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== dS.out[i];
    off += 256;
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
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) {
        s2.a[l][i] <== s1.out[l][i];   s2.b[l][i] <== bS.pubkey[l][i];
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
    for (var i = 0; i < 4; i++) rx.in[i] <== s3.out[0][i];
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
    component hS = Sha256(8 * 227);
    var op[3] = [0x6a, 0x4c, 0xe0];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hS.in[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        hS.in[24 + i] <== cbits.out[i];
        hS.in[280 + i] <== rsx.out[i];
        hS.in[536 + i] <== rsy.out[i];
        hS.in[792 + i] <== (i < 2) ? 0 : comb.out[255 - i];
        hS.in[1048 + i] <== qx.out[i];
        hS.in[1304 + i] <== lsb.out[i];
        hS.in[1560 + i] <== lab.out[i];
    }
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

component main = NestedChange();
