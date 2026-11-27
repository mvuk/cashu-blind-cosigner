pragma circom 2.1.0;
// 12 zk-credentials (skeleton).
// Credential (issuer-signed, EdDSA-Poseidon over BabyJubJub):
//   M = Poseidon(credId, holderCommit, birthDay, juris, accredited, expiryDay),  holderCommit = Poseidon(holderSecret)
// Issuer epoch record (BIP340-signed by the issuer; the PROGRAM checks that signature natively):
//   tagE = Poseidon(Ax, Ay, revRoot, epoch)       -- binds issuer key + revocation root + epoch in one leaf
// Statement: holder knows a credential signed by (Ax, Ay), not revoked (credId absent from the SMT revRoot),
//   not expired, satisfying policy (age >= minAgeDays, juris in allowMask, accredited if required);
//   nullifier = Poseidon(holderSecret, scope)  with scope = epoch (rate: once per epoch) or a constant (one-use).
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/eddsaposeidon.circom";
include "circomlib/circuits/smt/smtverifier.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template Credential(LEVELS) {
    signal input vh[2];          // PUBLIC leaf 0 (binding: the spend the co-signer is asked to sign)
    signal input tagE;           // PUBLIC
    signal input nullifier;      // PUBLIC
    signal input today;          // PUBLIC (policy word)
    signal input epoch;          // PUBLIC (policy word)
    signal input minAgeDays;     // PUBLIC (policy word)
    signal input needAcc;        // PUBLIC (policy word) 0/1
    signal input allowMask;      // PUBLIC (policy word) 64-bit jurisdiction allow-list
    signal input scope;          // PUBLIC (policy word): epoch for rate-limit mode, 0 for one-use

    signal input Ax; signal input Ay; signal input S; signal input R8x; signal input R8y;   // private
    signal input credId; signal input holderSecret; signal input birthDay; signal input juris;
    signal input accredited; signal input expiryDay;
    signal input revRoot; signal input siblings[LEVELS]; signal input oldKey; signal input oldValue; signal input isOld0;

    // issuer + revocation root + epoch -> tagE
    component t = Poseidon(4);
    t.inputs[0] <== Ax; t.inputs[1] <== Ay; t.inputs[2] <== revRoot; t.inputs[3] <== epoch;
    t.out === tagE;

    // credential signature
    component hc = Poseidon(1); hc.inputs[0] <== holderSecret;
    component m = Poseidon(6);
    m.inputs[0] <== credId; m.inputs[1] <== hc.out; m.inputs[2] <== birthDay;
    m.inputs[3] <== juris; m.inputs[4] <== accredited; m.inputs[5] <== expiryDay;
    component sig = EdDSAPoseidonVerifier();
    sig.enabled <== 1; sig.Ax <== Ax; sig.Ay <== Ay; sig.S <== S; sig.R8x <== R8x; sig.R8y <== R8y;
    sig.M <== m.out;

    // not revoked: credId is NOT a key of the revocation SMT
    component smt = SMTVerifier(LEVELS);
    smt.enabled <== 1; smt.fnc <== 1; smt.root <== revRoot; smt.siblings <== siblings;
    smt.oldKey <== oldKey; smt.oldValue <== oldValue; smt.isOld0 <== isOld0;
    smt.key <== credId; smt.value <== 0;

    // policy
    component r1 = Num2Bits(32); r1.in <== today;
    component r2 = Num2Bits(32); r2.in <== birthDay;
    component r3 = Num2Bits(32); r3.in <== expiryDay;
    component age = GreaterEqThan(33);            // today - birthDay >= minAgeDays
    age.in[0] <== today; age.in[1] <== birthDay + minAgeDays; age.out === 1;
    component live = LessThan(32);                // today < expiryDay
    live.in[0] <== today; live.in[1] <== expiryDay; live.out === 1;
    accredited * (accredited - 1) === 0;
    needAcc * (1 - accredited) === 0;
    component mb = Num2Bits(64); mb.in <== allowMask;
    component jeq[64]; signal jb[64]; var inSet = 0;
    for (var i = 0; i < 64; i++) {
        jeq[i] = IsEqual(); jeq[i].in[0] <== juris; jeq[i].in[1] <== i;
        jb[i] <== jeq[i].out * mb.out[i];
        inSet += jb[i];
    }
    inSet === 1;

    // nullifier
    component nf = Poseidon(2); nf.inputs[0] <== holderSecret; nf.inputs[1] <== scope;
    nf.out === nullifier;

    signal vhSq[2];                               // vh carried as a public input (binding only)
    vhSq[0] <== vh[0] * vh[0]; vhSq[1] <== vh[1] * vh[1];
}
