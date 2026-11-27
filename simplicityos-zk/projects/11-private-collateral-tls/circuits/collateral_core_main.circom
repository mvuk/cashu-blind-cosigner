pragma circom 2.1.0;
include "collateral.circom";
component main {public [vh, H, N, epoch, nullifier]} = Collateral();
