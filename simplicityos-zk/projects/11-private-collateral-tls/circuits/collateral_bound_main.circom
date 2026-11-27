pragma circom 2.1.0;
// tree convention: leaves [vh, H, nullifier, N * 2^32 + epoch]  (W = 4, 3 SHA nodes)
include "collateral.circom";
include "leaves.circom";
template Bound() {
    signal input vh[2]; signal input H[2]; signal input N; signal input epoch; signal input nullifier;
    signal input range[44]; signal input blinder[16];
    signal output root;
    component c = Collateral();
    c.vh <== vh; c.H <== H; c.N <== N; c.epoch <== epoch; c.nullifier <== nullifier;
    c.range <== range; c.blinder <== blinder;
    component nr = Num2Bits(64); nr.in <== N;
    component er = Num2Bits(32); er.in <== epoch;
    component l0 = LimbsBits(); l0.in <== vh;
    component l1 = LimbsBits(); l1.in <== H;
    component l2 = WordBits();  l2.in <== nullifier;
    component l3 = WordBits();  l3.in <== N * 4294967296 + epoch;
    component r = RootOfLeaves(4);
    r.leaf[0] <== l0.out; r.leaf[1] <== l1.out; r.leaf[2] <== l2.out; r.leaf[3] <== l3.out;
    root <== r.root;
}
component main = Bound();
