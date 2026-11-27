pragma circom 2.0.0;
// Measures the real build's binding cost: simple-groth16's SHA-256 public-values Merkle root
// over vh (leaf 0) plus N_VALUES public values.  Shared by 04, 07, 13.
include "/Users/matthew/simple-groth16/circuits/public_merkle.circom";
component main = PublicMerkleRoot(N_VALUES);
