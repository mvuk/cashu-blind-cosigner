pragma circom 2.1.0;
// helper for vectors only: outputs C_bids
include "circomlib/circuits/poseidon.circom";
template Board(N) {
    signal input auctionId; signal input seller[2]; signal input bid[N]; signal input salt[N]; signal input bidder[N][2];
    signal output cBids;
    component hb0 = Poseidon(3);
    hb0.inputs[0] <== auctionId; hb0.inputs[1] <== seller[0]; hb0.inputs[2] <== seller[1];
    signal h[N + 1]; h[0] <== hb0.out;
    component cj[N]; component hj[N];
    for (var j = 0; j < N; j++) {
        cj[j] = Poseidon(4);
        cj[j].inputs[0] <== bid[j]; cj[j].inputs[1] <== salt[j];
        cj[j].inputs[2] <== bidder[j][0]; cj[j].inputs[3] <== bidder[j][1];
        hj[j] = Poseidon(2); hj[j].inputs[0] <== h[j]; hj[j].inputs[1] <== cj[j].out;
        h[j + 1] <== hj[j].out;
    }
    cBids <== h[N];
}
component main = Board(8);
