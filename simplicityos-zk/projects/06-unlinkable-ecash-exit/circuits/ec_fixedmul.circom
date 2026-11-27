pragma circom 2.0.2;
// measurement only: one fixed-base secp256k1 scalar multiplication k*G (circom-ecdsa ECDSAPrivToPub, stride 8 tables)
include "../third_party/circom-ecdsa/circuits/ecdsa.circom";
component main = ECDSAPrivToPub(64, 4);
