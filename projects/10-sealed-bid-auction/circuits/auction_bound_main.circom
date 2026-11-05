pragma circom 2.1.0;
include "auction.circom";
include "public_merkle.circom";
template Bound(N) {
    signal input vh[2]; signal input cBids; signal input auctionId; signal input seller[2];
    signal input bid[N]; signal input salt[N]; signal input bidder[N][2]; signal input w; signal input change;
    signal output root;
    component c = Auction(N);
    c.vh <== vh; c.cBids <== cBids; c.auctionId <== auctionId; c.seller <== seller; c.bid <== bid;
    c.salt <== salt; c.bidder <== bidder; c.w <== w; c.change <== change;
    component m = PublicMerkleRoot(1);
    m.sighash <== vh; m.values[0] <== cBids; root <== m.root;
}
component main = Bound(8);
