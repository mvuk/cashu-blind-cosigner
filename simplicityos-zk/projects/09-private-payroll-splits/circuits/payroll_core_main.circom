pragma circom 2.1.0;
include "payroll.circom";
// N = 4 payees.  Public inputs as plain signals (the "input"/limbs convention): vh limbs, C_T.
component main {public [vh, cT]} = Payroll(4);
