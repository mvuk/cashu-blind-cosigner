pragma circom 2.1.0;
// SHA-256 Merkle root over W = 2^d leaves given as bits (message order), the simple-groth16 tree
// (groth/core/binding.py): node = SHA256(l || r), signal = root with its top three bits cleared.
// Lets a 256-bit leaf (e.g. a hash the program also checks) go in as LimbsBits, a field element as WordBits.
include "public_merkle.circom";
template RootOfLeaves(W) {
    signal input leaf[W][256];
    signal output root;
    signal node[2 * W][256];
    for (var j = 0; j < W; j++) { node[W + j] <== leaf[j]; }
    component hn[W];
    for (var k = W - 1; k >= 1; k--) {
        hn[k] = HashNode();
        hn[k].left <== node[2 * k];
        hn[k].right <== node[2 * k + 1];
        node[k] <== hn[k].out;
    }
    var acc = 0; var pw = 1;
    for (var i = 255; i >= 3; i--) { acc += node[1][i] * pw; pw = pw * 2; }
    root <== acc;
}
