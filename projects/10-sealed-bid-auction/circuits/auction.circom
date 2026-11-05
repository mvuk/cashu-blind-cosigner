pragma circom 2.1.0;
// 10 sealed-bid auction settlement (skeleton, first price).
// Auction params A = (auction_id, seller_spkh).  Bid j: c_j = Poseidon(bid_j, salt_j, bidder_hi, bidder_lo)
// Board:  h_0 = Poseidon(auction_id, seller_hi, seller_lo), h_{j+1} = Poseidon(h_j, c_j),  C_bids = h_N
//   (the auctioneer signs C_bids at close; the program checks that BIP340 sig natively; each bidder
//    checks their own c_j is on the board before close.)
// Settlement spends the WINNER's uniform deposit coin (value D) to
//   [(p, seller_spkh), (D - p, bidder_w)]   with p = bid_w, w = argmax (ties -> lowest index),
//   and every committed bid <= D (a bid the deposit cannot cover is invalid).
// Losing bids, salts and bidder identities stay private witness.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "vh.circom";

template Auction(N) {
    signal input vh[2];           // PUBLIC leaf 0
    signal input cBids;           // PUBLIC leaf 1

    signal input auctionId;       // private (could be public; no need)
    signal input seller[2];       // private here; the deposit program also pins it natively
    signal input bid[N];
    signal input salt[N];
    signal input bidder[N][2];
    signal input w;               // winner index
    signal input change;          // D - p

    // board opens to C_bids
    component hb0 = Poseidon(3);
    hb0.inputs[0] <== auctionId; hb0.inputs[1] <== seller[0]; hb0.inputs[2] <== seller[1];
    signal h[N + 1];
    h[0] <== hb0.out;
    component cj[N]; component hj[N];
    for (var j = 0; j < N; j++) {
        cj[j] = Poseidon(4);
        cj[j].inputs[0] <== bid[j]; cj[j].inputs[1] <== salt[j];
        cj[j].inputs[2] <== bidder[j][0]; cj[j].inputs[3] <== bidder[j][1];
        hj[j] = Poseidon(2);
        hj[j].inputs[0] <== h[j]; hj[j].inputs[1] <== cj[j].out;
        h[j + 1] <== hj[j].out;
    }
    h[N] === cBids;

    // select the winner (one-hot on w)
    component isw[N];
    signal sb[N]; signal sh[N]; signal sl[N];
    var nsel = 0; var bw = 0; var whi = 0; var wlo = 0;
    for (var j = 0; j < N; j++) {
        isw[j] = IsEqual(); isw[j].in[0] <== j; isw[j].in[1] <== w;
        sb[j] <== isw[j].out * bid[j];
        sh[j] <== isw[j].out * bidder[j][0];
        sl[j] <== isw[j].out * bidder[j][1];
        nsel += isw[j].out; bw += sb[j]; whi += sh[j]; wlo += sl[j];
    }
    nsel === 1;
    signal p; p <== bw;

    // p is the max; strict against lower indices (tie-break); every bid <= D = p + change
    signal D; D <== p + change;
    component br[N]; component ge[N]; component gt[N]; component le[N]; component before[N];
    for (var j = 0; j < N; j++) {
        br[j] = Num2Bits(64); br[j].in <== bid[j];
        ge[j] = GreaterEqThan(64); ge[j].in[0] <== p; ge[j].in[1] <== bid[j];
        ge[j].out === 1;
        before[j] = LessThan(8); before[j].in[0] <== j; before[j].in[1] <== w;
        gt[j] = GreaterThan(64); gt[j].in[0] <== p; gt[j].in[1] <== bid[j];
        before[j].out * (1 - gt[j].out) === 0;
        le[j] = LessEqThan(65); le[j].in[0] <== bid[j]; le[j].in[1] <== D;
        le[j].out === 1;
    }

    // the outputs: seller gets p, the winner gets the change
    component v = VhFromOutputs(2);
    v.value[0] <== p;       v.spkh[0] <== seller;
    v.value[1] <== change;  v.spkh[1][0] <== whi; v.spkh[1][1] <== wlo;
    v.vh[0] === vh[0];
    v.vh[1] === vh[1];
}
