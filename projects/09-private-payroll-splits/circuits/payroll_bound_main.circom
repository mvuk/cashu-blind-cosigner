pragma circom 2.1.0;
// The simple-groth16 tree convention: one public signal, the SHA-256 Merkle root of [vh, C_T].
include "payroll.circom";
include "public_merkle.circom";

template Bound(N) {
    signal input vh[2];
    signal input cT;
    signal input salt;
    signal input payee[N][2];
    signal input bps[N];
    signal input cap[N];
    signal input q[N];
    signal input r[N];
    signal input V;
    signal output root;
    component c = Payroll(N);
    c.vh <== vh; c.cT <== cT; c.salt <== salt; c.payee <== payee;
    c.bps <== bps; c.cap <== cap; c.q <== q; c.r <== r; c.V <== V;
    component m = PublicMerkleRoot(1);
    m.sighash <== vh;
    m.values[0] <== cT;
    root <== m.root;
}
component main = Bound(4);
