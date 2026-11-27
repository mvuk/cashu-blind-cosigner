pragma circom 2.1.0;

// 07 unlinkable rate limit, design S (per-epoch slot nullifiers, RLN-without-shares):
// a registered user (Semaphore identity in userRoot) spends `amount` (public: the co-signer sees
// amounts anyway) using slot j in [0, N) of epoch e.  nf = Poseidon(secret, Poseidon(epoch, j)),
// and amount <= capPerSlot = cap / N.  N slots x cap/N bounds the epoch total at cap; the co-signer
// stores nf per epoch and sees no link between the user's coins.  The proof binds to vh.
// Skeleton: D = 10 (1024 users), N = 2^SLOT_BITS = 16 slots, 64-bit amounts.

include "membership_core.circom";

template RateLimitSlots(D, SLOT_BITS) {
    signal input vh_hi;
    signal input vh_lo;
    signal input userRoot;
    signal input epoch;
    signal input amount;
    signal input capPerSlot;
    signal output nf;
    signal input secret;
    signal input slot;
    signal input pathElements[D];
    signal input pathIndices[D];

    component sc = VhScope();          // range-checks the vh limbs; scope unused beyond binding
    sc.vh_hi <== vh_hi;
    sc.vh_lo <== vh_lo;
    sc.epoch <== epoch;
    signal bind;
    bind <== sc.scope * sc.scope;

    component sb = Num2Bits(SLOT_BITS);
    sb.in <== slot;
    component ext = Poseidon(2);
    ext.inputs[0] <== epoch;
    ext.inputs[1] <== slot;

    component id = Identity(D);
    id.secret <== secret;
    id.extNullifier <== ext.out;
    for (var j = 0; j < D; j++) {
        id.pathElements[j] <== pathElements[j];
        id.pathIndices[j] <== pathIndices[j];
    }
    id.root === userRoot;
    nf <== id.nullifier;

    component ab = Num2Bits(64);
    ab.in <== amount;
    component cb = Num2Bits(64);
    cb.in <== capPerSlot;
    component le = LessEqThan(64);
    le.in[0] <== amount;
    le.in[1] <== capPerSlot;
    le.out === 1;
}

component main {public [vh_hi, vh_lo, userRoot, epoch, amount, capPerSlot]} = RateLimitSlots(10, 4);
