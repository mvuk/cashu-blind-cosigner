pragma circom 2.0.2;

// integration-mint/ark, stages 3a/3b of a reserve melt/sweep on Ark: checkpoint output vout -> arkoor tx.
// Bark (construct_unsigned_arkoor_txs, checkpoint mode): version 3, locktime 0, one input (cpTxid:vout,
// Sequence::ZERO), outputs [(value, P2TR(outKey)), (0, P2A)]; value = the checkpoint output's amount (zero fee).
//   vout 0 (3a, payment): (path, value, outKey) opens Ac, the commitment Q (melt) / Op (sweep) signed and stage 2
//                         opened with the same x and dest (so the destination and amount Q authorised are bound;
//                         for a sweep, stage 2 checked dest = vault)
//   vout 1 (3b, change):  outKey = Kres, the reserve's own VTXO key (fixed joint key C), written by the co-signer
// Bound here: sha_prevouts = SHA256(cpTxid || u32le vout) with vout from the view (the session's output index),
// sha_amounts = SHA256(u64le value); sha_scriptpubkeys free (see the input side).
// Cpol is opened too, so the verifier is pinned per reserve like stage 2's.
// Public signal: Merkle root of [leaf0, Cpol]; leaf0 = outputs_hash of the blind view
//   OP_RETURN OP_PUSHDATA2 291 <c><R_S*x><R_S*y><Com><Qx><lamS><lamA><Kres><Ac><vout><path><sigma>
include "public_merkle.circom";
include "ark_common.circom";

template CpReserve() {
    // ---- the hidden transaction
    signal input value;
    signal input outKey[2];
    signal input cpTxid[2];          // the checkpoint txid (internal byte order, hi/lo), private
    signal input shaSpks[2];         // free (see below)
    // ---- the authorisation opening (payment role)
    signal input saltA;
    // ---- the policy (committed in Cpol)
    signal input meltCap;
    signal input velCap;
    signal input windowLen;
    signal input minOut;
    signal input vault[2];
    signal input saltP;
    // ---- the blind session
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
    signal input Kres[4];            // view: the reserve's own VTXO output key
    signal input Ac;                 // view: the package's authorisation commitment
    signal input vout;               // view: 0 payment, 1 change
    signal input path;               // view: 0 melt (Q signed Ac), 1 sweep (Op signed)
    signal input sigma;
    signal output root;

    vout * (vout - 1) === 0;
    path * (path - 1) === 0;
    component vb = Num2Bits(64);
    vb.in <== value;

    // ---- role rules
    component kb = HiLoBits();
    kb.hi <== outKey[0];
    kb.lo <== outKey[1];
    component AcP = Poseidon(5);
    AcP.inputs[0] <== path;
    AcP.inputs[1] <== value;
    AcP.inputs[2] <== outKey[0];
    AcP.inputs[3] <== outKey[1];
    AcP.inputs[4] <== saltA;
    (1 - vout) * (AcP.out - Ac) === 0;
    component kres = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) kres.in[i] <== Kres[i];
    for (var i = 0; i < 256; i++) vout * (kb.out[i] - kres.out[i]) === 0;

    component C = Poseidon(7);
    C.inputs[0] <== meltCap;
    C.inputs[1] <== velCap;
    C.inputs[2] <== windowLen;
    C.inputs[3] <== minOut;
    C.inputs[4] <== vault[0];
    C.inputs[5] <== vault[1];
    C.inputs[6] <== saltP;

    component sg = ArkSign();
    for (var i = 0; i < 4; i++) {
        sg.beta[i] <== beta[i]; sg.alpha[i] <== alpha[i]; sg.sA[i] <== sA[i]; sg.c[i] <== c[i];
        sg.Qx[i] <== Qx[i]; sg.lamS[i] <== lamS[i]; sg.lamA[i] <== lamA[i];
        for (var l = 0; l < 2; l++) { sg.W[l][i] <== W[l][i]; sg.Rs[l][i] <== Rs[l][i]; }
    }
    sg.rho <== rho;
    sg.nfOdd <== nfOdd;
    sg.sigma <== sigma;

    // ---- sha_outputs = SHA256((value, outKey) || u64le 0 || 04 51 02 4e 73)   56 bytes
    component o1 = P2TROut();
    o1.value <== value;
    for (var i = 0; i < 256; i++) o1.key[i] <== kb.out[i];
    component hOut = Sha256(8 * 56);
    for (var i = 0; i < 344; i++) hOut.in[i] <== o1.out[i];
    var tail[13] = [0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x51, 0x02, 0x4e, 0x73];
    for (var b = 0; b < 13; b++) for (var j = 0; j < 8; j++) hOut.in[344 + 8 * b + j] <== (tail[b] >> (7 - j)) & 1;

    // ---- input side
    component tb = HiLoBits();
    tb.hi <== cpTxid[0];
    tb.lo <== cpTxid[1];
    component hP = Sha256(8 * 36);
    for (var i = 0; i < 256; i++) hP.in[i] <== tb.out[i];
    for (var i = 0; i < 7; i++) hP.in[256 + i] <== 0;          // u32le vout: first byte = vout
    hP.in[263] <== vout;
    for (var i = 264; i < 288; i++) hP.in[i] <== 0;
    component sa = ShaAmount();
    sa.v <== value;
    // sha_scriptpubkeys is left free (as ark_policy): a signature under Qx only verifies in a spend of P2TR(Qx),
    // whose sighash commits to that script, so another script gives a useless signature. (Computing it here would
    // cost one SHA block, ~29k constraints, and push this circuit past 2^20.)
    component ss = HiLoBits();
    ss.hi <== shaSpks[0];
    ss.lo <== shaSpks[1];
    component tsh = TapSighashV3();
    for (var i = 0; i < 256; i++) {
        tsh.sp[i] <== hP.out[i]; tsh.sa[i] <== sa.out[i]; tsh.ss[i] <== ss.out[i]; tsh.so[i] <== hOut.out[i];
    }
    for (var i = 0; i < 256; i++) sg.m[i] <== tsh.m[i];

    // ---- the blind view: 4 + 291 = 295 bytes
    component acb = FieldBitsBE();
    acb.in <== Ac;
    component vh = ViewHash(295);
    var op[4] = [0x6a, 0x4d, 0x23, 0x01];
    for (var b = 0; b < 4; b++) for (var j = 0; j < 8; j++) vh.spk[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        vh.spk[32 + i] <== sg.cBits[i];
        vh.spk[288 + i] <== sg.rsxBits[i];
        vh.spk[544 + i] <== sg.rsyBits[i];
        vh.spk[800 + i] <== sg.comBits[i];
        vh.spk[1056 + i] <== sg.qxBits[i];
        vh.spk[1312 + i] <== sg.lamSBits[i];
        vh.spk[1568 + i] <== sg.lamABits[i];
        vh.spk[1824 + i] <== kres.out[i];
        vh.spk[2080 + i] <== acb.out[i];
    }
    for (var j = 0; j < 7; j++) vh.spk[2336 + j] <== 0;
    vh.spk[2343] <== vout;
    for (var j = 0; j < 7; j++) vh.spk[2344 + j] <== 0;
    vh.spk[2351] <== path;
    for (var j = 0; j < 7; j++) vh.spk[2352 + j] <== 0;
    vh.spk[2359] <== sigma;

    component mr = PublicMerkleRoot(1);
    mr.sighash[0] <== vh.hi;
    mr.sighash[1] <== vh.lo;
    mr.values[0] <== C.out;
    root <== mr.root;
}

component main = CpReserve();
