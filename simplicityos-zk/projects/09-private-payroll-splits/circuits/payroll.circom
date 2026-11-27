pragma circom 2.1.0;
// 09 private payroll / waterfall split (skeleton).
// Terms T = (salt, [(payee_spkh_i, bps_i, cap_i)]_{i<N}), committed as
//   C_T = Poseidon chain: h_0 = salt, h_{i+1} = Poseidon(h_i, spkh_hi, spkh_lo, bps_i, cap_i)
// Rule (ordered waterfall, generalises split-payment and paying-agent-waterfall):
//   rem_0 = V = sum of outputs (Ark off-chain spends carry no fee; the program checks V = input value)
//   out_i = min(cap_i, floor(rem_i * bps_i / 10000)) for i < N-1,  rem_{i+1} = rem_i - out_i
//   out_{N-1} = rem_{N-1}                      (residual payee; skeleton: all N outputs present, > 0)
// Statement: the transaction's outputs, whose logical hash is vh, are exactly
//   [(out_i, payee_spkh_i)]_{i<N} for terms opening C_T.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "vh.circom";

template Payroll(N) {
    signal input vh[2];            // PUBLIC: leaf 0
    signal input cT;               // PUBLIC: leaf 1 (fixed in the program / RECUR state)

    signal input salt;             // private
    signal input payee[N][2];      // private: SHA256(spk) limbs
    signal input bps[N];           // private: last entry unused
    signal input cap[N];           // private: last entry unused
    signal input q[N];             // private helper: floor(rem*bps/1e4)
    signal input r[N];             // private helper: remainder
    signal input V;                // private: coin value (program checks V = input value natively)

    // 1. terms open the commitment
    component ph[N];
    signal h[N + 1];
    h[0] <== salt;
    for (var i = 0; i < N; i++) {
        ph[i] = Poseidon(5);
        ph[i].inputs[0] <== h[i];
        ph[i].inputs[1] <== payee[i][0];
        ph[i].inputs[2] <== payee[i][1];
        ph[i].inputs[3] <== bps[i];
        ph[i].inputs[4] <== cap[i];
        h[i + 1] <== ph[i].out;
    }
    h[N] === cT;

    // 2. the rule, from V = sum of outputs
    signal out[N];
    signal rem[N];
    component vR = Num2Bits(64);
    vR.in <== V;
    rem[0] <== V;                                  // sum(out) == V holds by construction

    component bpsOk[N];
    component rOk[N];
    component capLt[N];
    component qR[N];
    component cR[N];
    signal capDelta[N];
    for (var i = 0; i < N - 1; i++) {
        bpsOk[i] = LessEqThan(14);                 // bps <= 10000
        bpsOk[i].in[0] <== bps[i];
        bpsOk[i].in[1] <== 10000;
        bpsOk[i].out === 1;
        rOk[i] = LessThan(14);                     // 0 <= r < 10000
        rOk[i].in[0] <== r[i];
        rOk[i].in[1] <== 10000;
        rOk[i].out === 1;
        qR[i] = Num2Bits(64); qR[i].in <== q[i];   // keep comparators sound
        cR[i] = Num2Bits(64); cR[i].in <== cap[i];
        rem[i] * bps[i] === q[i] * 10000 + r[i];
        capLt[i] = LessThan(64);                   // cap < q ?
        capLt[i].in[0] <== cap[i];
        capLt[i].in[1] <== q[i];
        capDelta[i] <== capLt[i].out * (cap[i] - q[i]);
        out[i] <== q[i] + capDelta[i];
        rem[i + 1] <== rem[i] - out[i];
    }
    out[N - 1] <== rem[N - 1];

    // 3. the outputs are exactly the payout; vh recomputed in-circuit (cheaper than 2N extra SHA leaves)
    component v = VhFromOutputs(N);
    for (var i = 0; i < N; i++) {
        v.value[i] <== out[i];                     // Num2Bits(64) inside: no negative / wrapped amounts
        v.spkh[i] <== payee[i];
    }
    v.vh[0] === vh[0];
    v.vh[1] === vh[1];
}
