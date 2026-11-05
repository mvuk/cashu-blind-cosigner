pragma circom 2.1.0;

// 04 anonymous guardians, variant B (one proof per guardian, no aggregator learns who):
// a Semaphore identity in the guardian root approves scope = Poseidon(vh, epoch); the proof
// itself is the approval (no EdDSA).  Nullifier = Poseidon(secret, scope) stops one guardian
// counting twice; the co-signer accumulates K distinct nullifiers for the same vh.
// Skeleton: D = 10.

include "membership_core.circom";

template GuardianSingle(D) {
    signal input vh_hi;
    signal input vh_lo;
    signal input root;
    signal input epoch;
    signal output nf;
    signal input secret;
    signal input pathElements[D];
    signal input pathIndices[D];

    component sc = VhScope();
    sc.vh_hi <== vh_hi;
    sc.vh_lo <== vh_lo;
    sc.epoch <== epoch;
    component id = Identity(D);
    id.secret <== secret;
    id.extNullifier <== sc.scope;
    for (var j = 0; j < D; j++) {
        id.pathElements[j] <== pathElements[j];
        id.pathIndices[j] <== pathIndices[j];
    }
    id.root === root;
    nf <== id.nullifier;
}

component main {public [vh_hi, vh_lo, root, epoch]} = GuardianSingle(10);
