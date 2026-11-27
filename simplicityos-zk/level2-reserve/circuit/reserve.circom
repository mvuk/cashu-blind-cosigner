pragma circom 2.0.2;

// Level 2, the Cashu reserve: the mint operator can't rug, and the co-signer stays blind.
//
// The reserve coin leaves only through spends this circuit can prove. A spend of the reserve (balance bal)
// is a hidden transaction with TWO outputs:
//     out1 = (x,       dest)      the payment
//     out2 = (bal - x, reserve)   the change, which MUST go back to the reserve key (a policy key)
// and it must satisfy, all private:
//   1. bal is the coin's real amount       (sha_amounts = SHA256(u64le bal) is computed here, inside m)
//   2. liabilities: reserve left >= liab   (bal - x >= liab), on EVERY spend, where liab opens Lc,
//      a salted commitment that the liabilities attester L signed; the co-signer's OS core checks L's
//      signature and its freshness itself, natively, before the engine runs
//   3. path melt  (p = 0): x <= meltCap
//      path sweep (p = 1): dest = the committed cold vault
//   4. velocity: the window state (melted, wstart) opens S_old; if now >= wstart + windowLen the window
//      rolls (melted' = x, wstart' = now), else melted' = melted + x; melted' <= velCap; S_new commits
//      (melted', wstart') under a fresh salt. The co-signer stores S per reserve and only accepts a proof
//      from its current S, so the state can't be rewound.
//   5. authorisation: (path, x, dest) opens Ac, a salted commitment that the quote key Q (melt) or the
//      operator Op (sweep) signed; the OS core checks that signature natively, for the key of the path
//   6. dust floor: x >= minOut and the change >= minOut
//   7. C = Poseidon(meltCap, velCap, windowLen, minOut, vault, reserve, salt): the policy's salted commitment,
//      pinned in the verifier program.
// plus level 2's blind Schnorr (m, R' = R + aG + bX, e, c = e + b), so the co-signer signs a blinded
// challenge and never sees the transaction, x, dest, bal, liab or the window state.
//
// Public signal: the Merkle root of [leaf0, C], leaf0 = outputs_hash of the BLIND VIEW the OS core builds:
// one 0-sat output to OP_RETURN OP_PUSHDATA1 233 <c><Rx><Ry><S_old><S_new><Lc><Ac><now u64be><path>. The OS
// core fills S_old from its own record, now from its own clock, Lc and Ac from the records L and Q/Op signed,
// and path from which key signed Ac, so the proof is bound to all of them.
include "public_merkle.circom";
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

template Reserve() {
    // ---- the hidden transaction
    signal input path;               // 0 melt, 1 sweep
    signal input x;                  // the payment
    signal input dest[2];            // its P2TR key (hi, lo)
    signal input bal;                // the reserve coin's amount (the one input)
    signal input locktime;
    signal input shaPrevouts[2];     // input-side digests the circuit doesn't need to open (hi, lo)
    signal input shaSpks[2];
    signal input shaSeqs[2];
    // ---- the policy (private, committed in C)
    signal input meltCap;
    signal input velCap;
    signal input windowLen;
    signal input minOut;
    signal input vault[2];
    signal input reserve[2];
    signal input saltP;
    // ---- the window state (private, committed in S_old / S_new)
    signal input melted;
    signal input wstart;
    signal input saltS;
    signal input saltS2;
    // ---- the liabilities (private, committed in Lc, which L signed)
    signal input liab;
    signal input saltL;
    // ---- the authorisation (private, committed in Ac, which Q or Op signed)
    signal input saltA;
    // ---- the co-signer's clock (it puts now in the blind view)
    signal input now;
    // ---- the blinding and the session
    signal input alpha[4];
    signal input beta[4];
    signal input R[2][4];
    signal input c[4];
    signal output root;

    // ---- ranges
    component r64[10];

    for (var i = 0; i < 10; i++) r64[i] = Num2Bits(64);
    r64[0].in <== x;
    r64[1].in <== bal;
    r64[2].in <== meltCap;
    r64[3].in <== velCap;
    r64[4].in <== windowLen;
    r64[5].in <== melted;
    r64[6].in <== wstart;
    r64[7].in <== liab;
    r64[8].in <== now;
    r64[9].in <== minOut;
    path * (path - 1) === 0;

    // ---- the payment fits the reserve; the change is what stays
    component xLeBal = LessEqThan(64);
    xLeBal.in[0] <== x;
    xLeBal.in[1] <== bal;
    xLeBal.out === 1;
    signal change;
    change <== bal - x;

    // ---- rule 2: reserve left >= liabilities (every spend)
    component covered = LessEqThan(64);
    covered.in[0] <== liab;
    covered.in[1] <== change;
    covered.out === 1;

    // ---- rule 6: dust floor on both outputs
    component dustX = GreaterEqThan(64);
    dustX.in[0] <== x;
    dustX.in[1] <== minOut;
    dustX.out === 1;
    component dustC = GreaterEqThan(64);
    dustC.in[0] <== change;
    dustC.in[1] <== minOut;
    dustC.out === 1;

    // ---- rule 3: melt cap, or sweep to the cold vault
    component capOk = LessEqThan(64);
    capOk.in[0] <== x;
    capOk.in[1] <== meltCap;
    (1 - path) * (1 - capOk.out) === 0;
    path * (dest[0] - vault[0]) === 0;
    path * (dest[1] - vault[1]) === 0;

    // ---- rule 4: velocity window
    component clockOk = GreaterEqThan(64);       // the clock never runs behind the window start
    clockOk.in[0] <== now;
    clockOk.in[1] <== wstart;
    clockOk.out === 1;
    component roll = GreaterEqThan(65);
    roll.in[0] <== now;
    roll.in[1] <== wstart + windowLen;
    signal meltedN;
    signal wstartN;
    signal rm;
    signal rw;
    rm <== roll.out * melted;
    rw <== roll.out * (now - wstart);
    meltedN <== melted + x - rm;
    wstartN <== wstart + rw;
    component velOk = LessEqThan(65);
    velOk.in[0] <== meltedN;
    velOk.in[1] <== velCap;
    velOk.out === 1;

    // ---- commitments
    component C = Poseidon(9);
    C.inputs[0] <== meltCap;
    C.inputs[1] <== velCap;
    C.inputs[2] <== windowLen;
    C.inputs[3] <== minOut;
    C.inputs[4] <== vault[0];
    C.inputs[5] <== vault[1];
    C.inputs[6] <== reserve[0];
    C.inputs[7] <== reserve[1];
    C.inputs[8] <== saltP;
    component Sold = Poseidon(3);
    Sold.inputs[0] <== melted;
    Sold.inputs[1] <== wstart;
    Sold.inputs[2] <== saltS;
    component Snew = Poseidon(3);
    Snew.inputs[0] <== meltedN;
    Snew.inputs[1] <== wstartN;
    Snew.inputs[2] <== saltS2;
    component Lc = Poseidon(2);
    Lc.inputs[0] <== liab;
    Lc.inputs[1] <== saltL;
    component Ac = Poseidon(5);
    Ac.inputs[0] <== path;
    Ac.inputs[1] <== x;
    Ac.inputs[2] <== dest[0];
    Ac.inputs[3] <== dest[1];
    Ac.inputs[4] <== saltA;

    // ---- rule 1 and the outputs: sha_amounts = SHA256(u64le bal); sha_outputs = SHA256(out1 || out2)
    component amt = LEBytesBits(8);
    amt.in <== bal;
    component hAmt = Sha256(64);
    for (var i = 0; i < 64; i++) hAmt.in[i] <== amt.out[i];
    component o1 = P2TROutputBits();
    o1.value <== x;
    o1.key[0] <== dest[0];
    o1.key[1] <== dest[1];
    component o2 = P2TROutputBits();
    o2.value <== change;
    o2.key[0] <== reserve[0];
    o2.key[1] <== reserve[1];
    component hOut = Sha256(688);
    for (var i = 0; i < 344; i++) { hOut.in[i] <== o1.out[i]; hOut.in[344 + i] <== o2.out[i]; }

    // ---- m = TapSighash(epoch 0, SIGHASH_DEFAULT, version 2, locktime, the 4 input digests, sha_outputs,
    //      spend type 0, input 0)     64 + 175 = 239 bytes
    component lt = LEBytesBits(4);
    lt.in <== locktime;
    component d[3];
    d[0] = HiLoBits(); d[0].hi <== shaPrevouts[0]; d[0].lo <== shaPrevouts[1];
    d[1] = HiLoBits(); d[1].hi <== shaSpks[0];     d[1].lo <== shaSpks[1];
    d[2] = HiLoBits(); d[2].hi <== shaSeqs[0];     d[2].lo <== shaSeqs[1];
    component hM = Sha256(8 * 239);
    var tsTag[256] = tap_sighash_tag_bits();
    for (var i = 0; i < 256; i++) { hM.in[i] <== tsTag[i]; hM.in[256 + i] <== tsTag[i]; }
    var off = 512;
    var pre[6] = [0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
    for (var b = 0; b < 6; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (pre[b] >> (7 - j)) & 1;
    off += 48;
    for (var i = 0; i < 32; i++) hM.in[off + i] <== lt.out[i];
    off += 32;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== d[0].out[i];      // sha_prevouts
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hAmt.out[i];      // sha_amounts: bal, computed here
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== d[1].out[i];      // sha_scriptpubkeys
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== d[2].out[i];      // sha_sequences
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hOut.out[i];      // sha_outputs
    off += 256;
    for (var i = 0; i < 40; i++) hM.in[off + i] <== 0;
    off += 40;
    assert(off == 8 * 239);

    // ---- R' = R + alpha*G + beta*X, even y   (level 2)
    component aG = ECDSAPrivToPub(64, 4);
    component bX = FixedBaseMulX(64, 4);
    for (var i = 0; i < 4; i++) { aG.privkey[i] <== alpha[i]; bX.privkey[i] <== beta[i]; }
    component s1 = Secp256k1AddUnequal(64, 4);
    component s2 = Secp256k1AddUnequal(64, 4);
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s1.a[l][i] <== R[l][i]; s1.b[l][i] <== aG.pubkey[l][i]; }
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s2.a[l][i] <== s1.out[l][i]; s2.b[l][i] <== bX.pubkey[l][i]; }
    component ry = Num2Bits(64);
    ry.in <== s2.out[1][0];
    ry.out[0] === 0;

    // ---- e = H_BIP340/challenge(R'x || Xx || m);  c = e + beta mod n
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

    // ---- leaf0 = outputs_hash(blind view) = SHA(SHA(u64be 0) || SHA(SHA(spk))),
    //      spk = 6a 4c e9 <c><Rx><Ry><S_old><S_new><Lc><Ac><now u64be><path>      236 bytes
    component cbits = LimbsToBitsBE();
    component rxb = LimbsToBitsBE();
    component ryb = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { cbits.in[i] <== c[i]; rxb.in[i] <== R[0][i]; ryb.in[i] <== R[1][i]; }
    component so = FieldBitsBE();
    so.in <== Sold.out;
    component sn = FieldBitsBE();
    sn.in <== Snew.out;
    component lcb = FieldBitsBE();
    lcb.in <== Lc.out;
    component acb = FieldBitsBE();
    acb.in <== Ac.out;
    component nowb = BEBytesBits(8);
    nowb.in <== now;
    component hS = Sha256(8 * 236);
    var op[3] = [0x6a, 0x4c, 0xe9];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hS.in[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        hS.in[24 + i] <== cbits.out[i];
        hS.in[280 + i] <== rxb.out[i];
        hS.in[536 + i] <== ryb.out[i];
        hS.in[792 + i] <== so.out[i];
        hS.in[1048 + i] <== sn.out[i];
        hS.in[1304 + i] <== lcb.out[i];
        hS.in[1560 + i] <== acb.out[i];
    }
    for (var i = 0; i < 64; i++) hS.in[1816 + i] <== nowb.out[i];
    for (var i = 0; i < 7; i++) hS.in[1880 + i] <== 0;            // the path byte: 0x00 melt, 0x01 sweep
    hS.in[1887] <== path;
    component hSS = Sha256(256);
    for (var i = 0; i < 256; i++) hSS.in[i] <== hS.out[i];
    component hV = Sha256(512);
    var h0[256] = sha256_u64be_zero_bits();
    for (var i = 0; i < 256; i++) { hV.in[i] <== h0[i]; hV.in[256 + i] <== hSS.out[i]; }
    component vhHi = Num128BE();
    component vhLo = Num128BE();
    for (var i = 0; i < 128; i++) { vhHi.in[i] <== hV.out[i]; vhLo.in[i] <== hV.out[128 + i]; }

    // ---- the bound public signal: root of [leaf0, C]
    component mr = PublicMerkleRoot(1);
    mr.sighash[0] <== vhHi.out;
    mr.sighash[1] <== vhLo.out;
    mr.values[0] <== C.out;
    root <== mr.root;
}

component main = Reserve();
