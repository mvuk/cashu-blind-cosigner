# Level 2: blind co-signing

The co-signer signs **without seeing the transaction**. A Groth16 proof, checked by the same SimplicityOS
engine and the same universal verifier as level 1, convinces it of three things:
- the blinded challenge it is asked to sign is well formed;
- it belongs to a hidden transaction;
- that transaction satisfies the hidden, salted policy committed in the coin's program.

## Protocol (blind Schnorr, Fuchsbauer–Wolf shape)

| Step | Who | What |
|---|---|---|
| 1 | co-signer | picks `r`, keeps it in **its own nonce store** (`nonce_store.py`), sends `R = rG`. At most **one open nonce per co-signer key**: a second request while a session is open is refused (an abandoned one is burned after a timeout, never signed with) |
| 2 | user | picks `α, β`; `R' = R + αG + βX` (even y); `m` = BIP341 sighash of the hidden tx; `e = H_BIP340(R'x, Xx, m)`; `c = e + β mod n` |
| 3 | user | proves `blind_policy` (below) and sends `c` and the proof |
| 4 | co-signer (OS core) | builds the **blind view** itself from `(c, R)`: a transaction with one output, `OP_RETURN OP_PUSHDATA1 96 <c><Rx><Ry>` |
| 5 | co-signer (engine) | the nonce is taken from the store and burned first; then the universal verifier, policy commitment `C` pinned, `outputs_hash` binding against the blind view. On accept: `s = r + c·x` |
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
python3 session.py s1 cashu_melt        # the co-signer's R (r stays in build/cosigner_state/), a hidden payment, blinding, circuit input
nix develop -c python3 cosign.py s1     # prove → blind view → engine → blind sign (nonce burned) → unblind → libsecp256k1
python3 cosign.py s1 --abort            # or: give the session up (its nonce is burned unsigned)
```

The co-signer's nonce state is `build/cosigner_state/<Xx>.json` (`nonce_store.py`): one record per co-signer key,
shared by the flat and the nested co-signer (one open session per *key*, across protocols), written atomically under
an flock. The user's `build/<s>.session.json` never holds `r`. Rules: one open nonce per key; the user's statement
commitment `com` (if any) is taken *before* the nonce and checked at signing; a nonce is burned before the proof is
checked; single use survives restarts. Tested by `sec_ros_wellformed_queries`, `sec_ros_sequential_cosigner`,
`sec_ros_commit_first_cosigner`, `sec_nonce_state_persisted`.

## Real payments with change (`nested/change/`, `../level1-universal/change/`)

The circuits above prove a 1-output spend that pays out the whole coin. The change variants prove a real payment:
exactly two outputs, **output 0** `pay ≤ cap` to the allowed key and **output 1** the change back to the coin's own
script, with the output digests computed over both outputs exactly as libsimplicity and BIP341 do.

| Circuit | Constraints | Change script | Amounts | Setup |
|---|---|---|---|---|
| `level1-universal/change/circuit/change_policy.circom` | 208,866 | its SHA-256 is committed in `C = Poseidon(cap, allow, home, salt)` (pinned by the program) | not provable at level 1 (`outputs_hash` has no inputs); the co-signer sees the tx | ppot 2^18, `zkey beacon` |
| `nested/change/circuit/nested_change.circom` | 1,004,018 | `OP_1 <Qx>`, Qx from the co-signer's own blind view; `sha_scriptpubkeys` is computed from the same Qx | `pay + change = inValue`, `sha_amounts = SHA256(u64le inValue)` computed in the circuit, so the sum is against the coin's real value | ppot 2^20, `zkey beacon` |

level 1: `outputs_hash = SHA256(SHA256(u64be pay ‖ u64be change) ‖ SHA256(SHA256(spk0) ‖ SHA256(spk1)))`.
Level 2: `sha_outputs = SHA256(u64le pay ‖ 0x22 5120 key ‖ u64le change ‖ 0x22 5120 Qx)` inside the BIP341 sighash.
The order is fixed (payment first). The level-1 home script must not depend on the program's own CMR (circular);
level 2 has no such issue because the change script comes from the coin's output key in the view.

```sh
cd ../level1-universal/change && nix develop -c ./setup.sh && python3 spends.py && nix develop -c ./prove.sh payroll_change
cd nested/change && nix develop -c ./setup.sh && python3 session.py nc1 cashu_melt && nix develop -c python3 cosign.py nc1
```

## Not yet (honest list)

- **ROS: fixed by one open nonce per key; commit-before-nonce is enforced in the nested co-signer only.**
  `tests/security` found (`sec_ros_wellformed_queries`) that the proof alone does not stop ROS: with 256 or more
  open nonces, honestly blinded (provable) queries forge a 257th signature on any message. The co-signers now
  refuse a second open nonce per key (`nonce_store.py`, flat and nested, in memory and on disk), so those sessions
  never exist; the same attack against the fixed co-signer is refused at its second nonce.
  Commit-before-nonce: the **nested** co-signer takes `Com = Poseidon(m, β, ρ)` before it draws its nonces and
  uses only that Com (its circuit opens Com, so c is derived from the committed m and β). α* is not committed: it
  contains the user's MuSig2 nonce coefficient, which depends on captaind's nonce. So in the nested protocol
  commit-first is defence in depth, and the one-open-nonce rule is what stops ROS.
  The **flat** co-signer stores a `com` given at commit and checks it at signing, but `blind_policy.circom` does not
  open it yet. The exact circuit change (not made here: the flat circuit's artifacts are shared with the regtest
  integration and the cached test chain, and a change needs a new setup):
  1. a private input `rho`, and `Com = Poseidon(11)(mHi, mLo, alpha[0..3], beta[0..3], rho)`, with `mHi`, `mLo` the
     two 128-bit halves of `hM.out` (as `nested_policy.circom` does with `Num128BE`);
  2. the blind view becomes `OP_RETURN OP_PUSHDATA1 128 <c><Rx><Ry><Com>` (131-byte spk): `hS = Sha256(8 * 131)`,
     `Com` as 256 bits via `Num2Bits_strict` with the top two bits 0 (as the nested `comb`), header `6a 4c 80`;
  3. `blind_view_tx(c, R, com)` with the Com the co-signer stored at `commit(sid, com)`.
  About +30k constraints (`hS` goes from 2 to 3 SHA blocks; Poseidon(11) and the bit split are small).
  A cryptographer still needs to review the whole composition (`projects/15-blind-cosigner/DESIGN.md` §6).
- **Free input-side digests (flat and nested circuits).** `blind_policy.circom` and `nested_policy.circom` take
  `shaPrevouts`, `shaAmounts`, `shaSpks` and `shaSeqs` as free private inputs (`u2_blind_policy_vectors`,
  `l2_other_coin_same_key`). Precisely: the co-signer learns only that *some* transaction whose sighash it cannot
  see pays ≤ cap to the allowed key; which coin(s) that transaction spends, their amounts and scripts are unproven.
  In the flat protocol every coin under key X has the same script `P2TR(X)`, so pinning `shaSpks` would not help;
  what differs is the outpoint, and a proof under coin A's policy signs a spend of any coin under X. The free
  digests also allow a hidden multi-input transaction (input 0 signed). In the nested protocol each coin has its own
  output key Q (a signature under Q is useless for other keys), so the remaining freedom is coins with the same Q.
  **Fixed in `nested/change`**: `sha_scriptpubkeys` and `sha_amounts` are computed in the circuit, from the view's Qx
  and from `inValue`, for exactly one input. Still free there: `sha_prevouts` (which coin of the same Q, same value)
  and `sha_sequences`/locktime.
- **Change outputs** are in the change circuits above; the flat `blind_policy` has no change variant (the nested
  one is the Bark shape). No P2A fee anchor or third output.
- **Ark's signatures per payment.** An arkoor send needs several co-signatures (checkpoint, outputs), and
  each would need its own blinded challenge and proof.
- **Phase 2 of the setup** has one dev contributor (the change circuits: a public beacon, reproducible, still a dev
  setup). Production needs a ceremony, or fflonk.
- **Linking by key.** The co-signer still learns which of its keys was used, and so which coin.
  Rerandomised keys are level 3 (research).
- **Unlinkability evidence.** `blind.linkable()` (which only checked that every pairing is algebraically
  consistent, true for unblinded sessions too) is replaced by `blind.naive_link` / `link_matrix` (a distinguisher
  that links every unblinded session, checked on a control set) and `blind.pairing_consistent` (the necessary
  condition). `l2_unlinkable` and `sec_unlinkable_with_control` use both. The nested `protocol.linkable()` is still
  the consistency-only check.
