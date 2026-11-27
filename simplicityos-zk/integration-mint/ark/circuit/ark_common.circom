pragma circom 2.0.2;

// integration-mint/ark: templates shared by vtxo_reserve.circom and cp_reserve.circom.
// ArkSign is integration/l2/circuit/ark_policy.circom's blind-Schnorr core, unchanged in substance:
//   Com = Poseidon(mHi, mLo, beta, rho);  R = R_S* + alpha*G + (sigma ? -1 : 1)*beta*K + W  (W on the curve)
//   nf = parity of R;  e = H_BIP340/challenge(R.x || Qx || m);  c = nf*lamS*e + beta (mod n)
//   captaind's partial: sA*G == nf*W + (e*lamA mod n)*A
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
include "ark_consts.circom";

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

// a number < 2^(8 nbytes) -> big-endian bits
template BEBytesBits(nbytes) {
    signal input in;
    signal output out[8 * nbytes];
    component b = Num2Bits(8 * nbytes);
    b.in <== in;
    for (var i = 0; i < 8 * nbytes; i++) out[i] <== b.out[8 * nbytes - 1 - i];
}

// a field element -> its canonical 32-byte big-endian encoding as bits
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

template Select4() {
    signal input sel;
    signal input a[4];
    signal input b[4];
    signal output out[4];
    for (var i = 0; i < 4; i++) out[i] <== a[i] + sel * (b[i] - a[i]);
}

// one BIP341 output: u64le value || 22 51 20 || key bits   (43 bytes)
template P2TROut() {
    signal input value;
    signal input key[256];
    signal output out[344];
    component v = LEBytesBits(8);
    v.in <== value;
    for (var i = 0; i < 64; i++) out[i] <== v.out[i];
    var hdr[3] = [0x22, 0x51, 0x20];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) out[64 + 8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) out[88 + i] <== key[i];
}

// m = TapSighash of input 0 (epoch 0, SIGHASH_DEFAULT, tx version 3, locktime 0, key path), Bark's arkoor shape
template TapSighashV3() {
    signal input sp[256];       // sha_prevouts
    signal input sa[256];       // sha_amounts
    signal input ss[256];       // sha_scriptpubkeys
    signal input so[256];       // sha_outputs
    signal output m[256];
    component hM = Sha256(8 * 239);
    var tsTag[256] = tap_sighash_tag_bits();
    var sq[256] = sha_seq_zero_bits();
    for (var i = 0; i < 256; i++) { hM.in[i] <== tsTag[i]; hM.in[256 + i] <== tsTag[i]; }
    var off = 512;
    var pre[10] = [0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];   // epoch, hashtype, version 3, locktime 0
    for (var b = 0; b < 10; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (pre[b] >> (7 - j)) & 1;
    off += 80;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== sp[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== sa[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== ss[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== sq[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== so[i];
    off += 256;
    for (var i = 0; i < 40; i++) hM.in[off + i] <== 0;
    off += 40;
    assert(off == 8 * 239);
    for (var i = 0; i < 256; i++) m[i] <== hM.out[i];
}

// sha_amounts = SHA256(u64le v)  (one input)
template ShaAmount() {
    signal input v;
    signal output out[256];
    component le = LEBytesBits(8);
    le.in <== v;
    component h = Sha256(64);
    for (var i = 0; i < 64; i++) h.in[i] <== le.out[i];
    for (var i = 0; i < 256; i++) out[i] <== h.out[i];
}

// sha_scriptpubkeys = SHA256(22 51 20 Qx): the input is an output of the signing key itself
template ShaSpkP2TR() {
    signal input key[256];
    signal output out[256];
    component h = Sha256(8 * 35);
    var hdr[3] = [0x22, 0x51, 0x20];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) h.in[8 * b + j] <== (hdr[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) h.in[24 + i] <== key[i];
    for (var i = 0; i < 256; i++) out[i] <== h.out[i];
}

// outputs_hash of a one-output blind view: SHA(SHA(u64be 0) || SHA(SHA(spk))) as (hi, lo)
template ViewHash(nbytes) {
    signal input spk[8 * nbytes];
    signal output hi;
    signal output lo;
    component hS = Sha256(8 * nbytes);
    for (var i = 0; i < 8 * nbytes; i++) hS.in[i] <== spk[i];
    component hSS = Sha256(256);
    for (var i = 0; i < 256; i++) hSS.in[i] <== hS.out[i];
    component hV = Sha256(512);
    var h0[256] = sha256_u64be_zero_bits();
    for (var i = 0; i < 256; i++) { hV.in[i] <== h0[i]; hV.in[256 + i] <== hSS.out[i]; }
    component vhHi = Num128BE();
    component vhLo = Num128BE();
    for (var i = 0; i < 128; i++) { vhHi.in[i] <== hV.out[i]; vhLo.in[i] <== hV.out[128 + i]; }
    hi <== vhHi.out;
    lo <== vhLo.out;
}

template ArkSign() {
    signal input m[256];
    signal input beta[4];
    signal input rho;
    signal input alpha[4];
    signal input W[2][4];
    signal input nfOdd;
    signal input sA[4];
    signal input c[4];
    signal input Rs[2][4];
    signal input Qx[4];
    signal input lamS[4];
    signal input lamA[4];
    signal input sigma;
    signal output qxBits[256];
    signal output cBits[256];
    signal output rsxBits[256];
    signal output rsyBits[256];
    signal output comBits[256];
    signal output lamSBits[256];
    signal output lamABits[256];

    var nL[4] = secp_n_limbs();
    var pL[4] = secp_p_limbs();
    sigma * (sigma - 1) === 0;

    component mHi = Num128BE();
    component mLo = Num128BE();
    for (var i = 0; i < 128; i++) { mHi.in[i] <== m[i]; mLo.in[i] <== m[128 + i]; }
    component com = Poseidon(7);
    com.inputs[0] <== mHi.out;
    com.inputs[1] <== mLo.out;
    for (var i = 0; i < 4; i++) com.inputs[2 + i] <== beta[i];
    com.inputs[6] <== rho;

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
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s1.a[l][i] <== Rs[l][i]; s1.b[l][i] <== aG.pubkey[l][i]; }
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
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s3.a[l][i] <== s2.out[l][i]; s3.b[l][i] <== W[l][i]; }
    component ry = Num2Bits(64);
    ry.in <== s3.out[1][0];
    ry.out[0] === nfOdd;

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
        hE.in[1024 + i] <== m[i];
    }
    component eL = BitsBEToLimbs();
    for (var i = 0; i < 256; i++) eL.in[i] <== hE.out[i];

    component lsb = LimbsToBitsBE();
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

    component cb = LimbsToBitsBE();
    component rsx = LimbsToBitsBE();
    component rsy = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { cb.in[i] <== c[i]; rsx.in[i] <== Rs[0][i]; rsy.in[i] <== Rs[1][i]; }
    component comb = FieldBitsBE();
    comb.in <== com.out;
    for (var i = 0; i < 256; i++) {
        qxBits[i] <== qx.out[i];
        cBits[i] <== cb.out[i];
        rsxBits[i] <== rsx.out[i];
        rsyBits[i] <== rsy.out[i];
        comBits[i] <== comb.out[i];
        lamSBits[i] <== lsb.out[i];
        lamABits[i] <== lab.out[i];
    }
}
