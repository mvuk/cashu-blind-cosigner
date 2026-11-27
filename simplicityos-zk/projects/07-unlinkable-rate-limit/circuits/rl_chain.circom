pragma circom 2.1.0;

// 07 unlinkable rate limit, design C (private running-total note chain, exact cap):
// the user holds a private note n = Poseidon(secret, epoch, total, salt) in the co-signer's
// append-only per-epoch note tree.  A spend of `amount`:
//   first spend of the epoch: nf = Poseidon(1, secret, epoch), old total = 0 (no note path);
//   later spends: the old note is in noteRoot, nf = Poseidon(2, secret, oldNote);
//   newTotal = oldTotal + amount <= cap; newNote = Poseidon(secret, epoch, newTotal, newSalt) is
//   appended by the co-signer.  The co-signer stores nf (one per note) and appends newNote.
// Skeleton: user tree D_U = 10, note tree D_N = 16 (65k spends per epoch), 64-bit amounts.

include "membership_core.circom";

template RateLimitChain(DU, DN) {
    signal input vh_hi;
    signal input vh_lo;
    signal input userRoot;
    signal input noteRoot;
    signal input epoch;
    signal input amount;
    signal input cap;
    signal output nf;
    signal output newNote;
    signal input secret;
    signal input userPath[DU];
    signal input userIdx[DU];
    signal input isFirst;
    signal input oldTotal;
    signal input oldSalt;
    signal input notePath[DN];
    signal input noteIdx[DN];
    signal input newSalt;

    component sc = VhScope();
    sc.vh_hi <== vh_hi;
    sc.vh_lo <== vh_lo;
    sc.epoch <== epoch;
    signal bind;
    bind <== sc.scope * sc.scope;

    isFirst * (1 - isFirst) === 0;

    // registered user
    component ic = Poseidon(1);
    ic.inputs[0] <== secret;
    component um = MerkleRoot(DU);
    um.leaf <== ic.out;
    for (var j = 0; j < DU; j++) { um.pathElements[j] <== userPath[j]; um.pathIndices[j] <== userIdx[j]; }
    um.root === userRoot;

    // old note (skipped on the first spend)
    oldTotal * isFirst === 0;
    component on = Poseidon(4);
    on.inputs[0] <== secret; on.inputs[1] <== epoch; on.inputs[2] <== oldTotal; on.inputs[3] <== oldSalt;
    component nm = MerkleRoot(DN);
    nm.leaf <== on.out;
    for (var j = 0; j < DN; j++) { nm.pathElements[j] <== notePath[j]; nm.pathIndices[j] <== noteIdx[j]; }
    (nm.root - noteRoot) * (1 - isFirst) === 0;

    component nf1 = Poseidon(3);
    nf1.inputs[0] <== 1; nf1.inputs[1] <== secret; nf1.inputs[2] <== epoch;
    component nf2 = Poseidon(3);
    nf2.inputs[0] <== 2; nf2.inputs[1] <== secret; nf2.inputs[2] <== on.out;
    nf <== nf2.out + isFirst * (nf1.out - nf2.out);

    // running total
    component b0 = Num2Bits(64); b0.in <== oldTotal;
    component b1 = Num2Bits(64); b1.in <== amount;
    component b2 = Num2Bits(64); b2.in <== cap;
    component le = LessEqThan(65);
    le.in[0] <== oldTotal + amount;
    le.in[1] <== cap;
    le.out === 1;

    component nn = Poseidon(4);
    nn.inputs[0] <== secret; nn.inputs[1] <== epoch; nn.inputs[2] <== oldTotal + amount; nn.inputs[3] <== newSalt;
    newNote <== nn.out;
}

component main {public [vh_hi, vh_lo, userRoot, noteRoot, epoch, amount, cap]} = RateLimitChain(10, 16);
