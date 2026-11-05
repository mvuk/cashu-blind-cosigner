pragma circom 2.0.0;

// 01, "input" binding variant (simple-groth16 --sighash-input style): no in-circuit SHA.
// Public inputs: vhm = vh with its top three bits cleared (the program compares it with outputs_hash,
// masked), and H. Costs the verifier one extra public input (about 6.2-6.6M mWU) instead of about 60k
// constraints. Used here to measure the prove pipeline with a small ptau.
include "circomlib/circuits/poseidon.circom";

template PayForProofInput() {
    signal input x;     // private
    signal input vhm;   // public
    signal input H;     // public
    component p = Poseidon(1);
    p.inputs[0] <== x;
    p.out === H;
    signal vsq <== vhm * vhm;   // ties vhm into the constraint system (no-op otherwise optimised away)
}

component main {public [vhm, H]} = PayForProofInput();
