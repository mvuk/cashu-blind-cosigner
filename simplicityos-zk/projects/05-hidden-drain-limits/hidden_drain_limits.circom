pragma circom 2.1.6;

// 05-hidden-drain-limits (SKELETON). The drain policy T = (per-melt cap, window cap, window length,
// floor) is secret, committed as hT = Poseidon(T, tsalt); the window state is committed too. The circuit
// proves one spend satisfies T and moves the state correctly.
//
//   public  vh[2]   the RECUR logical-payment hash (binding leaf 0), two 128-bit limbs
//   public  x       the payout (output 0 of the logical payment; visible anyway)
//   public  rest    the change left in the coin (output 1; visible anyway)
//   public  t       the clock record's time (K-signed; checked by the program)
//   output  hT      Poseidon(mcap, wcap, wlen, floor, tsalt): the policy the coin is committed to
//   output  hOld    Poseidon(melted, ws, salt)
//   output  hNew    Poseidon(melted', ws', salt')
//   private mcap, wcap, wlen, floor, tsalt, melted, ws, salt, salt'
//
// The program recomputes vh from (x, rest, dsh, ssh), checks hT and hOld against the coin's committed
// state and derives the successor key from hNew. In the real build every public value is a leaf of the
// SHA-256 public-values root.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

template U64() {
    signal input in;
    component b = Num2Bits(64);
    b.in <== in;
}

template HiddenDrainLimits() {
    signal input vh[2];
    signal input x;
    signal input rest;
    signal input t;
    signal input mcap;
    signal input wcap;
    signal input wlen;
    signal input floor;
    signal input tsalt;
    signal input melted;
    signal input ws;
    signal input salt;
    signal input salt2;
    signal output hT;
    signal output hOld;
    signal output hNew;

    signal vhSq[2];
    vhSq[0] <== vh[0] * vh[0];
    vhSq[1] <== vh[1] * vh[1];

    component r[9];
    for (var i = 0; i < 9; i++) { r[i] = U64(); }
    r[0].in <== x; r[1].in <== rest; r[2].in <== t; r[3].in <== mcap; r[4].in <== wcap;
    r[5].in <== wlen; r[6].in <== floor; r[7].in <== melted; r[8].in <== ws;

    // per-melt cap
    component c1 = LessEqThan(64);
    c1.in[0] <== x;
    c1.in[1] <== mcap;
    c1.out === 1;

    // window roll and window cap
    component roll = LessEqThan(65);
    roll.in[0] <== ws + wlen;
    roll.in[1] <== t;
    signal acc <== melted + x;
    signal nMelted <== roll.out * (x - acc) + acc;
    signal nWs <== roll.out * (t - ws) + ws;
    component c2 = LessEqThan(65);
    c2.in[0] <== nMelted;
    c2.in[1] <== wcap;
    c2.out === 1;

    // floor: the change left behind
    component c3 = LessEqThan(64);
    c3.in[0] <== floor;
    c3.in[1] <== rest;
    c3.out === 1;

    component ht = Poseidon(5);
    ht.inputs[0] <== mcap; ht.inputs[1] <== wcap; ht.inputs[2] <== wlen; ht.inputs[3] <== floor;
    ht.inputs[4] <== tsalt;
    hT <== ht.out;
    component ho = Poseidon(3);
    ho.inputs[0] <== melted; ho.inputs[1] <== ws; ho.inputs[2] <== salt;
    hOld <== ho.out;
    component hn = Poseidon(3);
    hn.inputs[0] <== nMelted; hn.inputs[1] <== nWs; hn.inputs[2] <== salt2;
    hNew <== hn.out;
}

component main {public [vh, x, rest, t]} = HiddenDrainLimits();
