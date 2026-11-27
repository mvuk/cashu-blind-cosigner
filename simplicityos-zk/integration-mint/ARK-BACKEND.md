# The Ark backend for BLINDPAY: what remains (12:10, stopped before the deadline)

Status: **not built.** BLINDPAY's only backend is still `onchain-dev` (an on-chain P2TR reserve signed by `cosignerd.py`),
and that is not parity with cashu-simplicityos. Why I stopped: the 2^21 powers of tau is not here. At 12:08,
`toolchain/ptau/ppot_0080_21.ptau` was 0 bytes and the 12 parts held about 270 MB of 2.4 GB after 10 minutes
(S3 timeouts in `fetch21.log`). At that rate it lands after the deadline, and a 2^21 phase-2 setup takes more time after that.

## What one reserve melt on Ark is (checked in shepherd-bark `lib/src/arkoor/mod.rs`)

An arkoor payment of x from a reserve VTXO of bal, with change back:

| # | Transaction | Key the co-signer signs with | What it must prove |
|---|---|---|---|
| 1 | ownership attestation, preimage = prefix ‖ vtxo id ‖ u32 count=**2** ‖ (amount ‖ policy)×2 | C = KeyAgg(U, S) | the message is an attestation (the domain) |
| 2 | VTXO → checkpoint tx: outputs `[cp(x), cp(bal−x), P2A]`, both to the checkpoint key Kreq | KeyAgg(C, A) + VTXO tweak | **all the reserve rules on the amounts**: x ≤ 200k (melt), the window S_old → S_new ≤ 300k/3600 s, bal − x ≥ liab opening Lc, (path, x) opening Ac; bal = the input amount (in sha_amounts) |
| 3a | checkpoint output 0 → arkoor tx paying x to dest | KeyAgg(C, A) + checkpoint tweak | outKey = dest and value = x, both opening the **same Ac** (so the destination Q authorised is bound); sweep: dest = vault |
| 3b | checkpoint output 1 → arkoor tx paying bal − x back | same key as 3a | outKey = the reserve's OWN VTXO key (the co-signer writes it into the view, like Kreq), value ≥ liab |

So a melt needs four blind signatures, not three. Two of them (3a, 3b) are on the same key and stage at the same time.

## What remains, in order

1. **Change to a fixed key.** The reserve's change must pay the same joint key C, so its VTXO key is one the co-signer
   can compute. This means a fixed user share U for the reserve (as RECUR's `--state-secret`) and the same expiry,
   via `assign-next` with a fixed T, so that change_policy "inherit" lands on C again.
   Check that bark tolerates two key indices with one pubkey.
2. **Circuit `vtxo_reserve.circom`.** Start from `integration/l2/circuit/ark_policy.circom` (nested MuSig2, R_S*,
   captaind's partial, ktable/atable).
   - Outputs: [(x, Kreq), (bal − x, Kreq), P2A], which is 2 more SHA blocks in sha_outputs.
   - sha_amounts computed from bal, as `level2-reserve/circuit/reserve.circom` does.
   - Add reserve.circom's rules: the cap, window, Lc floor, Ac, and the C opening with meltCap/velCap/windowLen/minOut/vault.
   - View: add S_old, S_new, Lc, Ac, now and path to the OP_RETURN (the co-signer writes S_old and now itself).
   - Estimate: 976k + 2 SHA blocks (~60k) + the rules (~120k) ≈ 1.16M constraints. **That needs 2^21**, setup with a
     beacon phase 2 (≈ 30–40 min under the lock, after the ptau lands).
3. **Circuit `cp_reserve.circom`** (stages 3a/3b). ark_policy at Kreq = 0, plus:
   - payment: (outKey, value) open the same Ac as stage 2 (Ac is in both views);
   - change: outKey = the reserve VTXO key, which the co-signer writes, value = bal − x.
   About 980k constraints, so it fits 2^20 (≈ 10 min setup).
4. **Ownership with 2 outputs.** `own_policy.circom` hard-codes a 114-byte preimage (one output). It needs a variant for
   count = 2: a longer preimage, one more SHA block, and a new setup (≈ 10 min, 2^20).
5. **Co-signer (Rust, `integration/overlay/cosigner/blind.rs`, copied into integration-mint/overlay and rebuilt under
   the lock):**
   - stage names vtxo-reserve / cp-reserve;
   - the per-reserve record (S, L's key, Q/Op keys, C), with the OS core's sig_L freshness and sig_Q/sig_Op checks
     moved over from `cosignerd.py`;
   - S advances only when stage 2 is signed;
   - the ROS guard keyed by (key, stage, output index) with Com-first, so 3a and 3b may be open together.
     Honest cost: two concurrent nonces on one key, each bound to its own committed Com.
   - the zk-blind engine with the new verifier CMRs per reserve C.
6. **Wallet helper (`integration/l2/blindwallet.py`, copied):**
   - detect stage 2 / 3a / 3b from the prevout and the output index;
   - build the inputs above; one Ac / Lc / S_new shared across the package;
   - rapidsnark instead of snarkjs prove (sessions expire after 120 s: snarkjs on ~1M constraints was the
     l2blind "session expired" failure);
   - cancel all open sessions on any refusal.
7. **blindpay.py:** an `ark` branch:
   - `pay` runs `sdemo <reserve-wallet> send <ark addr> x` with ZK_BLIND_* set and the reserve context (liab, Q auth)
     written where the helper reads it;
   - `receive` runs `sdemo receive` for the reserve program;
   - the recovery exit uses shepherd's pre-signed claim (`recover-offline`, co-signer and captaind stopped), which
     funding already does.
8. Then rerun M1 with BLINDPAY_BACKEND=ark (test 1-step deposits first), and switch the default.

Rough total once the 2^21 ptau is on disk: 3 circuits (~2 h to write and test-vector), 3 setups (~1 h under the
lock), the co-signer and wallet changes (~1–2 h), runs (~4 payments × 3–5 min each).
