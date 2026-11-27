pragma circom 2.1.0;

// 13 anonymous treasury vote (aggregator proof): up to K voters from the committed weighted roll
// (Poseidon root of leaves Poseidon(Ax, Ay, w), snapshotted per proposal) EdDSA-Poseidon signed
// "yes" on M = Poseidon(scope, root), scope = Poseidon(vh_hi, vh_lo, proposal).
// Proven: sum of enabled voters' weights >= threshold.  Hidden: who, how many, each weight, the sum.
// Distinct voters: enabled slots come first, leaf indices strictly increasing among them.
// Optional hidden threshold: public thresholdCommit = Poseidon(threshold, salt) instead of threshold.
// Skeleton: K = 8 slots, D = 10, 32-bit weights.

include "membership_core.circom";
include "circomlib/circuits/eddsaposeidon.circom";

template WeightedVote(K, D, W) {
    // public
    signal input vh_hi;
    signal input vh_lo;
    signal input root;
    signal input proposal;
    signal input thresholdCommit;
    // private
    signal input threshold;
    signal input thresholdSalt;
    signal input en[K];
    signal input w[K];
    signal input Ax[K];
    signal input Ay[K];
    signal input R8x[K];
    signal input R8y[K];
    signal input S[K];
    signal input pathElements[K][D];
    signal input pathIndices[K][D];

    component sc = VhScope();
    sc.vh_hi <== vh_hi;
    sc.vh_lo <== vh_lo;
    sc.epoch <== proposal;
    component msg = Poseidon(2);
    msg.inputs[0] <== sc.scope;
    msg.inputs[1] <== root;

    component tc = Poseidon(2);
    tc.inputs[0] <== threshold;
    tc.inputs[1] <== thresholdSalt;
    tc.out === thresholdCommit;

    component leaf[K];
    component mr[K];
    component sig[K];
    component wb[K];
    component lt[K];
    signal contrib[K];
    signal ordered[K];
    var sum = 0;
    for (var i = 0; i < K; i++) {
        en[i] * (1 - en[i]) === 0;
        if (i > 0) { en[i] * (1 - en[i - 1]) === 0; }      // enabled slots first
        wb[i] = Num2Bits(W);
        wb[i].in <== w[i];
        leaf[i] = Poseidon(3);
        leaf[i].inputs[0] <== Ax[i];
        leaf[i].inputs[1] <== Ay[i];
        leaf[i].inputs[2] <== w[i];
        mr[i] = MerkleRoot(D);
        mr[i].leaf <== leaf[i].out;
        for (var j = 0; j < D; j++) {
            mr[i].pathElements[j] <== pathElements[i][j];
            mr[i].pathIndices[j] <== pathIndices[i][j];
        }
        (mr[i].root - root) * en[i] === 0;

        sig[i] = EdDSAPoseidonVerifier();
        sig[i].enabled <== en[i];
        sig[i].Ax <== Ax[i];
        sig[i].Ay <== Ay[i];
        sig[i].R8x <== R8x[i];
        sig[i].R8y <== R8y[i];
        sig[i].S <== S[i];
        sig[i].M <== msg.out;

        contrib[i] <== en[i] * w[i];
        sum += contrib[i];

        if (i > 0) {
            lt[i] = LessThan(D);
            lt[i].in[0] <== mr[i - 1].index;
            lt[i].in[1] <== mr[i].index;
            (1 - lt[i].out) * en[i] === 0;
        }
    }
    component tb = Num2Bits(W + 4);
    tb.in <== threshold;
    component ge = GreaterEqThan(W + 4);
    ge.in[0] <== sum;
    ge.in[1] <== threshold;
    ge.out === 1;
}

component main {public [vh_hi, vh_lo, root, proposal, thresholdCommit]} = WeightedVote(8, 10, 32);
