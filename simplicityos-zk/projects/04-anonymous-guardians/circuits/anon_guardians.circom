pragma circom 2.1.0;

// 04 anonymous guardians, variant A (aggregator proof): K distinct members of the committed
// guardian set (Poseidon root of leaves Poseidon(Ax, Ay), BabyJubJub keys) EdDSA-Poseidon signed
// M = Poseidon(scope, root), scope = Poseidon(vh_hi, vh_lo, epoch).  Which K members is hidden.
// Distinctness: leaf indices strictly increasing.  Per-(epoch, view) nullifiers
// nf_i = Poseidon(Ax_i, Ay_i, scope) are public outputs for the co-signer's store.
// Skeleton parameters: K = 3, D = 10 (1024 guardians max).

include "membership_core.circom";
include "circomlib/circuits/eddsaposeidon.circom";

template AnonGuardians(K, D) {
    // public
    signal input vh_hi;
    signal input vh_lo;
    signal input root;
    signal input epoch;
    signal output nf[K];
    // private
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
    sc.epoch <== epoch;

    component msg = Poseidon(2);
    msg.inputs[0] <== sc.scope;
    msg.inputs[1] <== root;

    component leaf[K];
    component mr[K];
    component sig[K];
    component nfh[K];
    component lt[K];
    for (var i = 0; i < K; i++) {
        leaf[i] = Poseidon(2);
        leaf[i].inputs[0] <== Ax[i];
        leaf[i].inputs[1] <== Ay[i];
        mr[i] = MerkleRoot(D);
        mr[i].leaf <== leaf[i].out;
        for (var j = 0; j < D; j++) {
            mr[i].pathElements[j] <== pathElements[i][j];
            mr[i].pathIndices[j] <== pathIndices[i][j];
        }
        mr[i].root === root;

        sig[i] = EdDSAPoseidonVerifier();
        sig[i].enabled <== 1;
        sig[i].Ax <== Ax[i];
        sig[i].Ay <== Ay[i];
        sig[i].R8x <== R8x[i];
        sig[i].R8y <== R8y[i];
        sig[i].S <== S[i];
        sig[i].M <== msg.out;

        nfh[i] = Poseidon(3);
        nfh[i].inputs[0] <== Ax[i];
        nfh[i].inputs[1] <== Ay[i];
        nfh[i].inputs[2] <== sc.scope;
        nf[i] <== nfh[i].out;

        if (i > 0) {
            lt[i] = LessThan(D);
            lt[i].in[0] <== mr[i - 1].index;
            lt[i].in[1] <== mr[i].index;
            lt[i].out === 1;
        }
    }
}

component main {public [vh_hi, vh_lo, root, epoch]} = AnonGuardians(3, 10);
