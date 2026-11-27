pragma circom 2.0.2;

// integration-mint/ark, stage 2 of a reserve melt/sweep on Ark: the reserve VTXO -> checkpoint tx.
// Bark (shepherd-bark lib/src/arkoor/mod.rs construct_unsigned_checkpoint_tx, change_vtxo_split_factor = 1):
//   version 3, locktime 0, one input (the reserve VTXO, Sequence::ZERO),
//   outputs [(x, P2TR(Kreq)), (bal - x, P2TR(Kreq)), (0, P2A 51024e73)]
// Kreq = the checkpoint key of the reserve's joint key C (the co-signer computes it and writes it in the view).
// This stage carries ALL the reserve rules (level2-reserve/circuit/reserve.circom):
//   1. bal is the input's real amount: sha_amounts = SHA256(u64le bal) is computed here (and sha_scriptpubkeys
//      from Qx: the input is an output of the signing key)
//   2. bal - x >= liab, liab opening Lc (L signed Lc; the OS core checks L's signature and freshness)
//   3. melt (path 0): x <= meltCap;  sweep (path 1): dest = vault
//   4. velocity window S_old -> S_new, melted' <= velCap
//   5. (path, x, dest) opens Ac (Q or Op signed Ac); the same Ac is opened again at stage 3a by the payment
//   6. dust floor: x >= minOut and bal - x >= minOut  (minOut >= 330: Bark then never adds dust isolation)
//   7. Cpol = Poseidon(meltCap, velCap, windowLen, minOut, vaultHi, vaultLo, saltP), pinned in the verifier
// plus integration/l2's blind Schnorr core (ArkSign).
// Public signal: Merkle root of [leaf0, Cpol]; leaf0 = outputs_hash of the blind view, one 0-sat output
//   OP_RETURN OP_PUSHDATA2 394 <c><R_S*x><R_S*y><Com><Qx><lamS><lamA><Kreq><S_old><S_new><Lc><Ac><now u64be><path><sigma>
include "public_merkle.circom";
include "ark_common.circom";

template VtxoReserve() {
    // ---- the hidden transaction
    signal input x;
    signal input bal;
    signal input shaPrevouts[2];     // free: which outpoint of this key (amount and script are bound)
    // ---- the policy (committed in Cpol)
    signal input meltCap;
    signal input velCap;
    signal input windowLen;
    signal input minOut;
    signal input vault[2];
    signal input saltP;
    // ---- the window state
    signal input melted;
    signal input wstart;
    signal input saltS;
    signal input saltS2;
    // ---- liabilities (Lc)
    signal input liab;
    signal input saltL;
    // ---- authorisation (Ac)
    signal input path;
    signal input dest[2];
    signal input saltA;
    // ---- the co-signer's clock
    signal input now;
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
    signal input Kreq[4];
    signal input sigma;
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

    // ---- pay + change = bal
    component xLeBal = LessEqThan(64);
    xLeBal.in[0] <== x;
    xLeBal.in[1] <== bal;
    xLeBal.out === 1;
    signal change;
    change <== bal - x;

    // ---- rule 2: liabilities floor
    component covered = LessEqThan(64);
    covered.in[0] <== liab;
    covered.in[1] <== change;
    covered.out === 1;

    // ---- rule 6: dust floor
    component dustX = GreaterEqThan(64);
    dustX.in[0] <== x;
    dustX.in[1] <== minOut;
    dustX.out === 1;
    component dustC = GreaterEqThan(64);
    dustC.in[0] <== change;
    dustC.in[1] <== minOut;
    dustC.out === 1;

    // ---- rule 3: melt cap / sweep to the vault
    component capOk = LessEqThan(64);
    capOk.in[0] <== x;
    capOk.in[1] <== meltCap;
    (1 - path) * (1 - capOk.out) === 0;
    path * (dest[0] - vault[0]) === 0;
    path * (dest[1] - vault[1]) === 0;

    // ---- rule 4: velocity window
    component clockOk = GreaterEqThan(64);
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
    component C = Poseidon(7);
    C.inputs[0] <== meltCap;
    C.inputs[1] <== velCap;
    C.inputs[2] <== windowLen;
    C.inputs[3] <== minOut;
    C.inputs[4] <== vault[0];
    C.inputs[5] <== vault[1];
    C.inputs[6] <== saltP;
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

    // ---- the blind session (gives qx bits etc.)
    component sg = ArkSign();
    for (var i = 0; i < 4; i++) {
        sg.beta[i] <== beta[i]; sg.alpha[i] <== alpha[i]; sg.sA[i] <== sA[i]; sg.c[i] <== c[i];
        sg.Qx[i] <== Qx[i]; sg.lamS[i] <== lamS[i]; sg.lamA[i] <== lamA[i];
        for (var l = 0; l < 2; l++) { sg.W[l][i] <== W[l][i]; sg.Rs[l][i] <== Rs[l][i]; }
    }
    sg.rho <== rho;
    sg.nfOdd <== nfOdd;
    sg.sigma <== sigma;

    // ---- sha_outputs = SHA256((x, Kreq) || (bal - x, Kreq) || u64le 0 || 04 51 02 4e 73)   99 bytes
    component kreqBits = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) kreqBits.in[i] <== Kreq[i];
    component o1 = P2TROut();
    component o2 = P2TROut();
    o1.value <== x;
    o2.value <== change;
    for (var i = 0; i < 256; i++) { o1.key[i] <== kreqBits.out[i]; o2.key[i] <== kreqBits.out[i]; }
    component hOut = Sha256(8 * 99);
    for (var i = 0; i < 344; i++) { hOut.in[i] <== o1.out[i]; hOut.in[344 + i] <== o2.out[i]; }
    var tail[13] = [0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x51, 0x02, 0x4e, 0x73];
    for (var b = 0; b < 13; b++) for (var j = 0; j < 8; j++) hOut.in[688 + 8 * b + j] <== (tail[b] >> (7 - j)) & 1;

    // ---- input side: amounts from bal, scriptpubkeys from Qx, prevouts free
    component sa = ShaAmount();
    sa.v <== bal;
    component qxb = LimbsToBitsBE();          // (ArkSign's outputs are only readable after m is set)
    for (var i = 0; i < 4; i++) qxb.in[i] <== Qx[i];
    component ss = ShaSpkP2TR();
    for (var i = 0; i < 256; i++) ss.key[i] <== qxb.out[i];
    component sp = HiLoBits();
    sp.hi <== shaPrevouts[0];
    sp.lo <== shaPrevouts[1];
    component tsh = TapSighashV3();
    for (var i = 0; i < 256; i++) {
        tsh.sp[i] <== sp.out[i]; tsh.sa[i] <== sa.out[i]; tsh.ss[i] <== ss.out[i]; tsh.so[i] <== hOut.out[i];
    }
    for (var i = 0; i < 256; i++) sg.m[i] <== tsh.m[i];

    // ---- the blind view: 4 + 394 = 398 bytes
    component so_ = FieldBitsBE(); so_.in <== Sold.out;
    component sn_ = FieldBitsBE(); sn_.in <== Snew.out;
    component lc_ = FieldBitsBE(); lc_.in <== Lc.out;
    component ac_ = FieldBitsBE(); ac_.in <== Ac.out;
    component nowb = BEBytesBits(8);
    nowb.in <== now;
    component vh = ViewHash(398);
    var op[4] = [0x6a, 0x4d, 0x8a, 0x01];
    for (var b = 0; b < 4; b++) for (var j = 0; j < 8; j++) vh.spk[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        vh.spk[32 + i] <== sg.cBits[i];
        vh.spk[288 + i] <== sg.rsxBits[i];
        vh.spk[544 + i] <== sg.rsyBits[i];
        vh.spk[800 + i] <== sg.comBits[i];
        vh.spk[1056 + i] <== sg.qxBits[i];
        vh.spk[1312 + i] <== sg.lamSBits[i];
        vh.spk[1568 + i] <== sg.lamABits[i];
        vh.spk[1824 + i] <== kreqBits.out[i];
        vh.spk[2080 + i] <== so_.out[i];
        vh.spk[2336 + i] <== sn_.out[i];
        vh.spk[2592 + i] <== lc_.out[i];
        vh.spk[2848 + i] <== ac_.out[i];
    }
    for (var i = 0; i < 64; i++) vh.spk[3104 + i] <== nowb.out[i];
    for (var j = 0; j < 7; j++) vh.spk[3168 + j] <== 0;
    vh.spk[3175] <== path;
    for (var j = 0; j < 7; j++) vh.spk[3176 + j] <== 0;
    vh.spk[3183] <== sigma;

    component mr = PublicMerkleRoot(1);
    mr.sighash[0] <== vh.hi;
    mr.sighash[1] <== vh.lo;
    mr.values[0] <== C.out;
    root <== mr.root;
}

component main = VtxoReserve();
