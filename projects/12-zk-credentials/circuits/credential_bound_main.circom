pragma circom 2.1.0;
// tree convention: leaves [vh, tagE, nullifier, policy]  (W = 4, 3 SHA nodes)
//   policy = today | epoch<<32 | minAgeDays<<64 | needAcc<<96 | scope<<104 | allowMask<<136   (200 bits)
include "credential.circom";
include "leaves.circom";
template Bound(LV) {
    signal input vh[2]; signal input tagE; signal input nullifier; signal input today; signal input epoch;
    signal input minAgeDays; signal input needAcc; signal input allowMask; signal input scope;
    signal input Ax; signal input Ay; signal input S; signal input R8x; signal input R8y;
    signal input credId; signal input holderSecret; signal input birthDay; signal input juris;
    signal input accredited; signal input expiryDay;
    signal input revRoot; signal input siblings[LV]; signal input oldKey; signal input oldValue; signal input isOld0;
    signal output root;
    component c = Credential(LV);
    c.vh <== vh; c.tagE <== tagE; c.nullifier <== nullifier; c.today <== today; c.epoch <== epoch;
    c.minAgeDays <== minAgeDays; c.needAcc <== needAcc; c.allowMask <== allowMask; c.scope <== scope;
    c.Ax <== Ax; c.Ay <== Ay; c.S <== S; c.R8x <== R8x; c.R8y <== R8y; c.credId <== credId;
    c.holderSecret <== holderSecret; c.birthDay <== birthDay; c.juris <== juris; c.accredited <== accredited;
    c.expiryDay <== expiryDay; c.revRoot <== revRoot; c.siblings <== siblings; c.oldKey <== oldKey;
    c.oldValue <== oldValue; c.isOld0 <== isOld0;
    component e = Num2Bits(32); e.in <== epoch;
    component a = Num2Bits(32); a.in <== minAgeDays;
    component s = Num2Bits(32); s.in <== scope;
    component n = Num2Bits(8);  n.in <== needAcc;
    component l0 = LimbsBits(); l0.in <== vh;
    component l1 = WordBits();  l1.in <== tagE;
    component l2 = WordBits();  l2.in <== nullifier;
    component l3 = WordBits();
    l3.in <== today + epoch * (1 << 32) + minAgeDays * (1 << 64) + needAcc * (1 << 96) + scope * (1 << 104) + allowMask * (1 << 136);
    component r = RootOfLeaves(4);
    r.leaf[0] <== l0.out; r.leaf[1] <== l1.out; r.leaf[2] <== l2.out; r.leaf[3] <== l3.out;
    root <== r.root;
}
component main = Bound(20);
