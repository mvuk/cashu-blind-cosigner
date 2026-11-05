pragma circom 2.1.6;

// 03-committed-reserve-state (SKELETON). The reserve's RECUR state travels as a Poseidon commitment;
// the circuit proves one melt or sweep moves it correctly.
//
//   public  vh[2]     the RECUR logical-payment hash (binding leaf 0), two 128-bit limbs
//   public  x         the payout (visible anyway: it is output 0 of the logical payment)
//   public  t         the clock record's time (K-signed; the program checks the signature)
//   public  isSweep   0 = melt, 1 = sweep (the taproot leaf the program runs)
//   output  hOld      Poseidon(melted, ws, total, salt): the state in the spent coin's key
//   output  hNew      Poseidon(melted', ws', total', salt'): the state in the successor's key
//   output  hL        Poseidon(liab, lt, lsalt): the liabilities record L signs (natively, BIP340)
//   private melted, ws, total, salt, salt', liab, lt, lsalt
//
// Policy constants are template parameters here (the mint's own fixture numbers): this project hides the
// state, 05 hides the policy. `total` is the reserve summed over all its coins; the coin being spent shows
// only its own value. In the real build every public value is a leaf of the SHA-256 public-values root.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template U64() {
    signal input in;
    component b = Num2Bits(64);
    b.in <== in;
}

template CommittedReserveState(MCAP, WCAP, WLEN, MAXAGE) {
    signal input vh[2];
    signal input x;
    signal input t;
    signal input isSweep;
    signal input melted;
    signal input ws;
    signal input total;
    signal input salt;
    signal input salt2;
    signal input liab;
    signal input lt;
    signal input lsalt;
    signal output hOld;
    signal output hNew;
    signal output hL;

    signal vhSq[2];
    vhSq[0] <== vh[0] * vh[0];
    vhSq[1] <== vh[1] * vh[1];
    isSweep * (1 - isSweep) === 0;

    component r[7];
    for (var i = 0; i < 7; i++) {
        r[i] = U64();
    }
    r[0].in <== x; r[1].in <== t; r[2].in <== melted; r[3].in <== ws;
    r[4].in <== total; r[5].in <== liab; r[6].in <== lt;

    // the window rolls when t >= ws + WLEN
    component roll = LessEqThan(65);
    roll.in[0] <== ws + WLEN;
    roll.in[1] <== t;
    signal acc <== melted + x;
    signal nMelted <== roll.out * (x - acc) + acc;
    signal nWs <== roll.out * (t - ws) + ws;
    component wcap = LessEqThan(65);
    wcap.in[0] <== nMelted;
    wcap.in[1] <== WCAP;
    wcap.out === 1;

    // melt: x <= per-melt cap
    component mcap = LessEqThan(64);
    mcap.in[0] <== x;
    mcap.in[1] <== MCAP;
    (1 - isSweep) * (1 - mcap.out) === 0;

    // 0 < x <= total; total' = total - x
    component pos = LessThan(64);
    pos.in[0] <== 0;
    pos.in[1] <== x;
    pos.out === 1;
    component bal = LessEqThan(64);
    bal.in[0] <== x;
    bal.in[1] <== total;
    bal.out === 1;
    signal nTotal <== total - x;

    // sweep: the liabilities record is fresh and the reserve left covers it
    component fresh = LessEqThan(65);
    fresh.in[0] <== t;
    fresh.in[1] <== lt + MAXAGE;
    isSweep * (1 - fresh.out) === 0;
    component floor = LessEqThan(64);
    floor.in[0] <== liab;
    floor.in[1] <== nTotal;
    isSweep * (1 - floor.out) === 0;

    component ho = Poseidon(4);
    ho.inputs[0] <== melted; ho.inputs[1] <== ws; ho.inputs[2] <== total; ho.inputs[3] <== salt;
    hOld <== ho.out;
    component hn = Poseidon(4);
    hn.inputs[0] <== nMelted; hn.inputs[1] <== nWs; hn.inputs[2] <== nTotal; hn.inputs[3] <== salt2;
    hNew <== hn.out;
    component hl = Poseidon(3);
    hl.inputs[0] <== liab; hl.inputs[1] <== lt; hl.inputs[2] <== lsalt;
    hL <== hl.out;
}

// cashu-reserve's fixture policy: 200k per melt, 300k per 3,600 s, liabilities record <= 600 s old
component main {public [vh, x, t, isSweep]} = CommittedReserveState(200000, 300000, 3600, 600);
