pragma circom 2.1.0;
// helper for vectors only: outputs C_T for given terms (no circomlibjs needed)
include "circomlib/circuits/poseidon.circom";
template Commit(N) {
    signal input salt; signal input payee[N][2]; signal input bps[N]; signal input cap[N];
    signal output cT;
    component ph[N]; signal h[N + 1];
    h[0] <== salt;
    for (var i = 0; i < N; i++) {
        ph[i] = Poseidon(5);
        ph[i].inputs[0] <== h[i]; ph[i].inputs[1] <== payee[i][0]; ph[i].inputs[2] <== payee[i][1];
        ph[i].inputs[3] <== bps[i]; ph[i].inputs[4] <== cap[i];
        h[i + 1] <== ph[i].out;
    }
    cT <== h[N];
}
component main = Commit(4);
