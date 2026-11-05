pragma circom 2.1.0;
include "credential.circom";
// revocation SMT depth 20 (~1M revoked ids)
component main {public [vh, tagE, nullifier, today, epoch, minAgeDays, needAcc, allowMask, scope]} = Credential(20);
