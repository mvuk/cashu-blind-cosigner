pragma circom 2.0.0;
// helper for vectors only: out = Poseidon(x)
include "circomlib/circuits/poseidon.circom";
template P() { signal input x; signal output out; component p = Poseidon(1); p.inputs[0] <== x; out <== p.out; }
component main = P();
