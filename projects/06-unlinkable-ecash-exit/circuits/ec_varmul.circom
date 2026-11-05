pragma circom 2.0.2;
// measurement only: one variable-base secp256k1 scalar multiplication (0xPARC circom-ecdsa, 4 x 64-bit limbs)
include "../third_party/circom-ecdsa/circuits/secp256k1.circom";
component main = Secp256k1ScalarMult(64, 4);
