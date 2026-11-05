pragma circom 2.1.0;
include "circomlib/circuits/poseidon.circom";
template Nf() { signal input acct; signal input epoch; signal output nf;
  component p = Poseidon(2); p.inputs[0] <== acct; p.inputs[1] <== epoch; nf <== p.out; }
component main = Nf();
