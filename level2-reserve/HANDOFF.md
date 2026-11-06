# Handoff: level2-reserve → the coding session

Matthew, 2026-11-06: one session does the presentation (deck/), the other does all the coding. This folder was
started by the presentation session; it is now yours. It never edited level2-blind/ or tests/.

## What is here

- **`circuit/reserve.circom`** (771,396 constraints, 2^20 setup): the blind Cashu reserve. The operator can't rug:
  every spend leaves reserve ≥ liabilities (L signs a salted commitment `Lc`; the OS core checks L's BIP340 signature
  and freshness ≤ 600 s natively); change must go back to the reserve key; melt ≤ 200k; sweep only to the vault;
  ≤ 300k per hour through hidden window state `S_old → S_new` that the co-signer stores per reserve; quote key Q
  (melt) / operator Op (sweep) sign a salted commitment `Ac` to `(path, x, dest)`, checked natively by the OS core;
  dust floor 330 sat. All bound through the blind view `OP_RETURN <c><Rx><Ry><S_old><S_new><Lc><Ac><now><path>`.
- **`reserve.py`** (parties and protocol), **`run.py`** (17 cases), **`setup.sh`**, **`README.md`** (rules, results,
  honest limits). Results: **17/17 end to end** (`out/summary.json`, `out/RS-*.json`, 855 s, every engine run 48,958,857 mWU);
  the first version (11 cases, before Q/Op and dust) passed 11/11 (`build/v1/`).
- **`circuit/claim.circom`** (compiled, NOT set up or run yet): the blind recovery claim, mirroring
  `ark-cosign legacy/solo.rs authenticate_claim` and bark `delayed_sign`: version 3, one input through the leaf
  `<delta> OP_CSV OP_DROP <S'> OP_CHECKSIG` (script-path sighash), the plan's locktime, outputs exactly
  `[(bal, P2TR beneficiary), (0, P2A)]`, beneficiary in `Cr = Poseidon(benHi, benLo, salt)` pinned. Shared templates
  in `circuit/common.circom`. Still to write: its Python session (script-path sighash, leaf hash, taproot output
  key), a setup, and cases (honest claim; pay EVIL; split value; other CSV/locktime than the plan).

## Gaps your work already closes (merge these in)

1. **Input binding**: `shaPrevouts` is a free private input here too, so the `l2_other_coin_same_key` finding
   (tests/SCOPE.md) applies to `reserve.circom` and `claim.circom`. Your nested change circuit fixes it.
2. **Commit-before-nonce** (ROS): not here; yours has it.
3. **Real Bark key shape**: here the coin is a key path to X alone (level 2's toy). Yours is the nested
   `KeyAgg(KeyAgg(U,S),A)` with change to `P2TR(Q)`.

Merging the reserve rules into `nested_change.circom` (1,004,018 constraints) adds roughly 120–130k (inferred from the
difference between reserve.circom and level 2's 647,257), so past 2^20: it needs the 2^21 ptau.

## Not done (also in README.md)

L is trusted for the number it signs (FEASIBILITY §2.2 design 1 would replace it); printing ecash outside the books;
several co-signatures per Ark payment; dev setup, Python crypto, no cryptographer review.

## Run

```sh
nix develop .. -c ./setup.sh                        # compile + Groth16 setup (7 min warm, 76 min the first time)
PROVER=rapidsnark nix develop .. -c python3 run.py  # the 17 cases, about 10–15 min
```
