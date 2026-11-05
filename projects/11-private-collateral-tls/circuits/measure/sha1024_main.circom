pragma circom 2.1.6;
// measure only: zk-email variable-length SHA-256 over a <= 1024-byte DKIM header
include "lib/sha.circom";
component main = Sha256Bytes(1024);
