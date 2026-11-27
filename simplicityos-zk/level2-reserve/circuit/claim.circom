pragma circom 2.0.2;

// The blind recovery claim: the reserve's only exit when the co-signer and the Ark server are gone.
//
// In shepherd the OS core pre-signs ONE claim per program coin (ark-cosign legacy/solo.rs authenticate_claim):
// a version-3 transaction, one input spent through the leaf delayed_sign(delta, S') = <delta> OP_CSV OP_DROP
// <S'> OP_CHECKSIG (bark lib.rs), the plan's locktime, and outputs exactly the committed recovery outputs for
// the coin's full value plus one 0-sat P2A fee anchor (claim_outputs). There the co-signer sees the coin's
// value and the beneficiary. Here it signs the claim BLIND, and this proof shows, privately:
//   m = BIP341 SCRIPT-PATH sighash (ext_flag 1) of: version 3, the plan's locktime, one input with
//       sequence = the CSV delta, spent through the plan's leaf;
//       outputs = [(bal, P2TR beneficiary), (0, P2A)]  -- the whole value to the beneficiary, nothing else
//   bal is the input's real amount (sha_amounts computed here)
//   the beneficiary opens Cr = Poseidon(benHi, benLo, salt), the recovery plan's commitment, pinned in the
//   verifier program
// plus level 2's blind Schnorr (R' = R + aG + bX, e, c = e + b).
//
// Public signal: the Merkle root of [leaf0, Cr]; leaf0 = outputs_hash of the blind view the OS core builds
// from its own plan: OP_RETURN OP_PUSHDATA1 136 <c><Rx><Ry><leaf hash><sequence u32be><locktime u32be>.
include "public_merkle.circom";
include "common.circom";

template Claim() {
    signal input bal;                // the reserve coin's amount (the claim's one input)
    signal input ben[2];             // the recovery beneficiary's P2TR key (hi, lo): private, in Cr
    signal input saltR;
    signal input shaPrevouts[2];     // input-side digests the circuit doesn't need to open (hi, lo)
    signal input shaSpks[2];
    signal input seq;                // the CSV delta, as the input's sequence (the OS core's plan)
    signal input locktime;           // the plan's locktime
    signal input leaf[2];            // the TapLeaf hash of delayed_sign(delta, S') (the OS core's plan)
    signal input alpha[4];
    signal input beta[4];
    signal input R[2][4];
    signal input c[4];
    signal output root;

    component rb = Num2Bits(64);
    rb.in <== bal;
    component rs = Num2Bits(16);     // a block-based CSV delta fits 16 bits
    rs.in <== seq;
    component rl = Num2Bits(32);
    rl.in <== locktime;

    component Cr = Poseidon(3);
    Cr.inputs[0] <== ben[0];
    Cr.inputs[1] <== ben[1];
    Cr.inputs[2] <== saltR;

    // ---- sha_amounts, sha_sequences, sha_outputs
    component amt = LEBytesBits(8);
    amt.in <== bal;
    component hAmt = Sha256(64);
    for (var i = 0; i < 64; i++) hAmt.in[i] <== amt.out[i];
    component sq = LEBytesBits(4);
    sq.in <== seq;
    component hSeq = Sha256(32);
    for (var i = 0; i < 32; i++) hSeq.in[i] <== sq.out[i];
    component o1 = P2TROutputBits();
    o1.value <== bal;
    o1.key[0] <== ben[0];
    o1.key[1] <== ben[1];
    component hOut = Sha256(8 * 56);                       // (bal, 5120 ben) 43 B || (0, 51024e73) 13 B
    for (var i = 0; i < 344; i++) hOut.in[i] <== o1.out[i];
    var anchor[13] = [0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x51, 0x02, 0x4e, 0x73];
    for (var b = 0; b < 13; b++) for (var j = 0; j < 8; j++) hOut.in[344 + 8 * b + j] <== (anchor[b] >> (7 - j)) & 1;

    // ---- m = TapSighash, script path: 00 00 || version 3 || locktime || 5 digests || 02 || input 0
    //      || leaf hash || key version 00 || codesep ffffffff        64 + 212 = 276 bytes
    component lt = LEBytesBits(4);
    lt.in <== locktime;
    component dp = HiLoBits(); dp.hi <== shaPrevouts[0]; dp.lo <== shaPrevouts[1];
    component ds = HiLoBits(); ds.hi <== shaSpks[0];     ds.lo <== shaSpks[1];
    component lf = HiLoBits(); lf.hi <== leaf[0];        lf.lo <== leaf[1];
    component hM = Sha256(8 * 276);
    var tsTag[256] = tap_sighash_tag_bits();
    for (var i = 0; i < 256; i++) { hM.in[i] <== tsTag[i]; hM.in[256 + i] <== tsTag[i]; }
    var off = 512;
    var pre[6] = [0x00, 0x00, 0x03, 0x00, 0x00, 0x00];      // epoch, SIGHASH_DEFAULT, version 3 LE
    for (var b = 0; b < 6; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (pre[b] >> (7 - j)) & 1;
    off += 48;
    for (var i = 0; i < 32; i++) hM.in[off + i] <== lt.out[i];
    off += 32;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== dp.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hAmt.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== ds.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hSeq.out[i];
    off += 256;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== hOut.out[i];
    off += 256;
    var post[5] = [0x02, 0x00, 0x00, 0x00, 0x00];          // spend type: ext_flag 1, no annex; input 0
    for (var b = 0; b < 5; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (post[b] >> (7 - j)) & 1;
    off += 40;
    for (var i = 0; i < 256; i++) hM.in[off + i] <== lf.out[i];
    off += 256;
    var tail[5] = [0x00, 0xff, 0xff, 0xff, 0xff];          // key version 0, codesep position none
    for (var b = 0; b < 5; b++) for (var j = 0; j < 8; j++) hM.in[off + 8 * b + j] <== (tail[b] >> (7 - j)) & 1;
    off += 40;
    assert(off == 8 * 276);

    // ---- R' = R + alpha*G + beta*X, even y;  e = H_BIP340/challenge(R'x || Xx || m);  c = e + beta mod n
    component aG = ECDSAPrivToPub(64, 4);
    component bX = FixedBaseMulX(64, 4);
    for (var i = 0; i < 4; i++) { aG.privkey[i] <== alpha[i]; bX.privkey[i] <== beta[i]; }
    component s1 = Secp256k1AddUnequal(64, 4);
    component s2 = Secp256k1AddUnequal(64, 4);
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s1.a[l][i] <== R[l][i]; s1.b[l][i] <== aG.pubkey[l][i]; }
    for (var l = 0; l < 2; l++) for (var i = 0; i < 4; i++) { s2.a[l][i] <== s1.out[l][i]; s2.b[l][i] <== bX.pubkey[l][i]; }
    component ry = Num2Bits(64);
    ry.in <== s2.out[1][0];
    ry.out[0] === 0;
    component rpx = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) rpx.in[i] <== s2.out[0][i];
    component hE = Sha256(8 * 160);
    var chTag[256] = bip340_challenge_tag_bits();
    var xx[256] = cosigner_x_bits();
    for (var i = 0; i < 256; i++) {
        hE.in[i] <== chTag[i];
        hE.in[256 + i] <== chTag[i];
        hE.in[512 + i] <== rpx.out[i];
        hE.in[768 + i] <== xx[i];
        hE.in[1024 + i] <== hM.out[i];
    }
    component eL = BitsBEToLimbs();
    for (var i = 0; i < 256; i++) eL.in[i] <== hE.out[i];
    component sum = BigAdd(64, 4);
    for (var i = 0; i < 4; i++) { sum.a[i] <== eL.out[i]; sum.b[i] <== beta[i]; }
    component md = BigMod(64, 4);
    var nL[4] = secp_n_limbs();
    for (var i = 0; i < 5; i++) md.a[i] <== sum.out[i];
    for (var i = 5; i < 8; i++) md.a[i] <== 0;
    for (var i = 0; i < 4; i++) md.b[i] <== nL[i];
    for (var i = 0; i < 4; i++) md.mod[i] === c[i];

    // ---- leaf0 = outputs_hash(blind view), spk = 6a 4c 88 <c><Rx><Ry><leaf><seq u32be><locktime u32be>  139 B
    component cbits = LimbsToBitsBE();
    component rxb = LimbsToBitsBE();
    component ryb = LimbsToBitsBE();
    for (var i = 0; i < 4; i++) { cbits.in[i] <== c[i]; rxb.in[i] <== R[0][i]; ryb.in[i] <== R[1][i]; }
    component sqb = BEBytesBits(4);
    sqb.in <== seq;
    component ltb = BEBytesBits(4);
    ltb.in <== locktime;
    component hS = Sha256(8 * 139);
    var op[3] = [0x6a, 0x4c, 0x88];
    for (var b = 0; b < 3; b++) for (var j = 0; j < 8; j++) hS.in[8 * b + j] <== (op[b] >> (7 - j)) & 1;
    for (var i = 0; i < 256; i++) {
        hS.in[24 + i] <== cbits.out[i];
        hS.in[280 + i] <== rxb.out[i];
        hS.in[536 + i] <== ryb.out[i];
        hS.in[792 + i] <== lf.out[i];
    }
    for (var i = 0; i < 32; i++) { hS.in[1048 + i] <== sqb.out[i]; hS.in[1080 + i] <== ltb.out[i]; }
    component hSS = Sha256(256);
    for (var i = 0; i < 256; i++) hSS.in[i] <== hS.out[i];
    component hV = Sha256(512);
    var h0[256] = sha256_u64be_zero_bits();
    for (var i = 0; i < 256; i++) { hV.in[i] <== h0[i]; hV.in[256 + i] <== hSS.out[i]; }
    component vhHi = Num128BE();
    component vhLo = Num128BE();
    for (var i = 0; i < 128; i++) { vhHi.in[i] <== hV.out[i]; vhLo.in[i] <== hV.out[128 + i]; }

    component mr = PublicMerkleRoot(1);
    mr.sighash[0] <== vhHi.out;
    mr.sighash[1] <== vhLo.out;
    mr.values[0] <== Cr.out;
    root <== mr.root;
}

component main = Claim();
