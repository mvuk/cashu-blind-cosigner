pragma circom 2.1.0;
include "auction.circom";
component main {public [vh, cBids]} = Auction(8);   // N = 8 bids
