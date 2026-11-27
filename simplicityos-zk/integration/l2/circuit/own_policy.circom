pragma circom 2.0.2;

// simplicityos-zk integration, Level 2: the BLIND OWNERSHIP ATTESTATION of an arkoor package.
// Bark asks the program key C = KeyAgg(U, S) (no server, no tweak) to sign
//   m = SHA256("arkoor cosign attestation       " || vtxo_id(36) || u32le count || u64le amount || policy(34))
// before captaind cosigns. That message carries the outputs and the amount, so it is blind-signed too. This proof
// says only that m IS such an attestation (domain separation: no Bitcoin sighash can be passed off as one), and
// that c is the well-formed blinded challenge for it:
//   pre  = 114 private bytes, the first 32 fixed to the prefix;  m = SHA256(pre)
//   Com  = Poseidon(mHi, mLo, beta, rho);  R = R_S* + alpha*G + (sigma ? -1 : 1)*beta*K;  nf = parity of R
//   e    = H_BIP340/challenge(R.x || Cx || m);  c = nf*lamS*e + beta  (mod n)
// Public signal: Merkle root of [outputs_hash(blind view), 0], blind view =
//   OP_RETURN OP_PUSHDATA2 257 <c><R_S*x><R_S*y><Com><Cx><lamS><0^32><OWNERSHIP_MARK><sigma>
include "public_merkle.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/poseidon.circom";
include "ecdsa.circom";
include "bigint.circom";
include "secp256k1.circom";
include "ktable.circom";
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


template OwnPolicy() {
    signal input pre[114];          // the attestation preimage, bytes (private)
    signal input beta[4];
    signal input rho;
    signal input alpha[4];          // alpha* + sigma'*beta*T
    signal input nfOdd;
    signal input c[4];
    signal input Rs[2][4];
    signal input Cx[4];             // x(C)
    signal input lamS[4];           // g*a_S
    signal input sigma;
    signal output root;
    var nL[4] = secp_n_limbs();
    var pL[4] = secp_p_limbs();
    sigma * (sigma - 1) === 0;

    // ---- m = SHA256(pre), pre[0..32) = the attestation prefix
    var px[256] = [0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
    component pb[114];
    component hM = Sha256(8 * 114);
    for (var b = 0; b < 114; b++) {
        pb[b] = Num2Bits(8);
        pb[b].in <== pre[b];
        for (var j = 0; j < 8; j++) hM.in[8 * b + j] <== pb[b].out[7 - j];
    }
    for (var i = 0; i < 256; i++) hM.in[i] === px[i];

    // ---- Com
    component mHi = Num128BE();
    component mLo = Num128BE();
    for (var i = 0; i < 128; i++) { mHi.in[i] <== hM.out[i]; mLo.in[i] <== hM.out[128 + i]; }
    component com = Poseidon(7);
    com.inputs[0] <== mHi.out;
    com.inputs[1] <== mLo.out;
    for (var i = 0; i < 4; i++) com.inputs[2 + i] <== beta[i];
    com.inputs[6] <== rho;

    // ---- R = R_S* + alpha*G + (+/-)beta*K
    component aG = ECDSAPrivToPub(64, 4);
    component bS = FixedBaseMulX(64, 4);
    for (var i = 0; i < 4; i++) { aG.privkey[i] <== alpha[i]; bS.privkey[i] <== beta[i]; }
    component negBy = BigSub(64, 4);
    for (var i = 0; i < 4; i++) { negBy.a[i] <== pL[i]; negBy.b[i] <== bS.pubkey[1][i]; }
    negBy.underflow === 0;
    component bsy = Select4();
    bsy.sel <== sigma;
    for (var i = 0; i < 4; i++) { bsy.a[i] <== bS.pubkey[1][i]; bsy.b[i] <== negBy.out[i]; }
    component s1 = Secp256k1AddUnequal(64, 4);
    component s2 = Secp256k1AddUnequal(64, 4);
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s1.a[l][i] <== Rs[l][i]; s1.b[l][i] <== aG.pubkey[l][i]; }
    for (var i = 0; i < 4; i++) {
        s2.a[0][i] <== s1.out[0][i]; s2.b[0][i] <== bS.pubkey[0][i];
        s2.a[1][i] <== s1.out[1][i]; s2.b[1][i] <== bsy.out[i];
    }
    component ry = Num2Bits(64);
    ry.in <== s2.out[1][0];
    ry.out[0] === nfOdd;

    // ---- e = H_BIP340/challenge(R.x || Cx || m)
    component rx = LimbsToBitsBE();
    component cxb = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { rx.in[i] <== s2.out[0][i]; cxb.in[i] <== Cx[i]; }
    component hE = Sha256(8 * 160);
    var chTag[256] = bip340_challenge_tag_bits();
    for (var i = 0; i < 256; i++) {
        hE.in[i] <== chTag[i]; hE.in[256 + i] <== chTag[i];
        hE.in[512 + i] <== rx.out[i]; hE.in[768 + i] <== cxb.out[i]; hE.in[1024 + i] <== hM.out[i];
    }
    component eL = BitsBEToLimbs();
    for (var i = 0; i < 256; i++) eL.in[i] <== hE.out[i];

    // ---- c = nf*lamS*e + beta mod n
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

    // ---- the blind view
    component cbits = LimbsToBitsBE();
    component rsx = LimbsToBitsBE();
    component rsy = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { cbits.in[i] <== c[i]; rsx.in[i] <== Rs[0][i]; rsy.in[i] <== Rs[1][i]; }
    component comb = Num2Bits_strict();
    comb.in <== com.out;
    var mark[256] = [1, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1];
    component hS = Sha256(8 * 261);
    var op[4] = [0x6a, 0x4d, 0x01, 0x01];
    for (var b = 0; b < 4; b++) for (var j = 0; j < 8; j++) hS.in[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        hS.in[32 + i] <== cbits.out[i];
        hS.in[288 + i] <== rsx.out[i];
        hS.in[544 + i] <== rsy.out[i];
        hS.in[800 + i] <== (i < 2) ? 0 : comb.out[255 - i];
        hS.in[1056 + i] <== cxb.out[i];
        hS.in[1312 + i] <== lsb.out[i];
        hS.in[1568 + i] <== 0;
        hS.in[1824 + i] <== mark[i];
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
    mr.values[0] <== 0;
    root <== mr.root;
}

component main = OwnPolicy();
