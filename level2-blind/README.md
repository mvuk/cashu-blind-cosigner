# Level 2: blind co-signing

The co-signer signs **without seeing the transaction**. A Groth16 proof, checked by the same SimplicityOS
engine and the same universal verifier as level 1, convinces it of three things:
- the blinded challenge it is asked to sign is well formed;
- it belongs to a hidden transaction;
- that transaction satisfies the hidden, salted policy committed in the coin's program.

## Protocol (blind Schnorr, Fuchsbauer–Wolf shape)

| Step | Who | What |
|---|---|---|
| 1 | co-signer | picks `r`, sends `R = rG` |
| 2 | user | picks `α, β`; `R' = R + αG + βX` (even y); `m` = BIP341 sighash of the hidden tx; `e = H_BIP340(R'x, Xx, m)`; `c = e + β mod n` |
| 3 | user | proves `blind_policy` (below) and sends `c` and the proof |
| 4 | co-signer (OS core) | builds the **blind view** itself from `(c, R)`: a transaction with one output, `OP_RETURN OP_PUSHDATA1 96 <c><Rx><Ry>` |
| 5 | co-signer (engine) | the universal verifier, policy commitment `C` pinned, `outputs_hash` binding against the blind view. On accept: `s = r + c·x` |
| 6 | user | `s' = s + α`. `(R'x, s')` is an ordinary BIP340 signature on `m` for `X` |

The co-signer sees `R`, `c`, `s`, the proof and the program. It never sees `m`, the transaction, `R'` or
`s'`. Every (session, signature) pairing is algebraically consistent (`α = s' − s`, `β = c − e`), so it
cannot link a session to the signature it produced.

## The circuit (`circuit/blind_policy.circom`, 647,257 constraints)

1. `m` = BIP341 key-path sighash, computed from the hidden output `(value, OP_1 <key>)` and private
   input-side digests.
2. Policy: `value ≤ cap` and `key` = the allowed key; `C = Poseidon(cap, keyHi, keyLo, salt)`.
3. `R' = R + αG + βX`, with `R'.y` even. Both multiplications are fixed-base: G from circom-ecdsa, and X
   (the co-signer's key) from a generated table (`gen_xtable.py`).
4. `e = H_BIP340/challenge(R'x ‖ Xx ‖ m)`, and `c = e + β mod n`.
5. Public signal: the Merkle root of `[outputs_hash(blind view), C]`.

## Run

```sh
nix develop -c ./setup.sh               # Groth16 setup (PSE ppot 2^20 + dev phase 2)
python3 session.py s1 cashu_melt        # the co-signer's R, a hidden payment, blinding, circuit input
nix develop -c python3 cosign.py s1     # prove → blind view → engine → blind sign → unblind → libsecp256k1
```

## Not yet (honest list)

- **Security review.** This is the algebra and the plumbing. Concurrent-session security (ROS) rests on the
  proof of well-formedness, as in Fuchsbauer–Wolf, but this composition has not been reviewed by a
  cryptographer. See `projects/15-blind-cosigner/DESIGN.md` §6.
- **Bark's nested MuSig2.** Here X is the whole output key. In Bark the co-signer's key sits inside
  `KeyAgg(KeyAgg(U,S),A)`, with captaind as a non-blind signer. The algebra for that is checked in
  `projects/15-blind-cosigner/experiments/blind_nested_musig2.py`; it is not wired in yet.
- **Ark's signatures per payment.** An arkoor send needs several co-signatures (checkpoint, outputs), and
  each would need its own blinded challenge and proof.
- **Phase 2 of the setup** has one dev contributor. Production needs a ceremony, or fflonk.
- **Linking by key.** The co-signer still learns which of its keys was used, and so which coin.
  Rerandomised keys are level 3 (research).
