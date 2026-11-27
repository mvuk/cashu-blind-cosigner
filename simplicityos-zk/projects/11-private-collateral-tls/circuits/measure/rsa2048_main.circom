pragma circom 2.1.6;
// measure only: zk-email RSA-2048 (e = 65537) verification, n = 121, k = 17
include "lib/rsa.circom";
component main = RSAVerifier65537(121, 17);
