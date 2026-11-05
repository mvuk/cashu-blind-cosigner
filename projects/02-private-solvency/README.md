# 02-private-solvency

_2026-11-05, shallow first look. **Measured** = run on this Mac. **Read** = read in code/docs.
**Inferred** = reasoned, not tested._

## 1. Goal

Publish and enforce "reserve ≥ outstanding ecash" without revealing either number. Liabilities come from
Poseidon sum-trees of issued (blind signatures) and spent (proofs, Y). The reserve is committed. The
co-signer enforces it on every sweep, and anyone can verify the published proof. This replaces the
trusted L signer in cashu-reserve's sweep path (read: `cashu_reserve.rs`, `chk_liab`/`chk_floor`).

- **Hidden from the public:** the reserve, ΣI, ΣS and the outstanding amount. They see roots, the
  commitment cR and "covered".
- **Hidden from the co-signer:** ΣI, ΣS, outstanding, and per-keyset volumes (FEASIBILITY 2.1).
- **Not hidden from the co-signer: the reserve.** On a sweep it sees the change output `rest`, which is
  the reserve left. That's why the proof doesn't take `rest` as a plain public leaf:
  - it commits `cR = SHA-256(u64be(reserve) ‖ salt)`;
  - the program recomputes cR natively from the real `rest` and a witness salt, so the co-signer is the
    one party that links cR to a real coin;
  - the public sees only cR, which is salted, so the 64-bit reserve can't be brute-forced.
- **Leaf 0 leaks via brute force (inferred):** `vh = sha(sha(x‖rest) ‖ sha(dsh‖ssh))`. If the program
  and fixtures are known, ssh (the successor key) is a function of small state values. Someone holding
  vh could search `rest`.
  - **Mitigation:** publish not vh but `SHA(vh ‖ r)`. Make leaf 1 a random r, so a public verifier
    gets node(leaf0, leaf1) and the other leaves. That costs one more leaf.
- **What the public must still trust:** that cR matched a real coin. Only the co-signer checked that.
  It should publish a signed receipt `(epoch, rootI, rootS, cR, proof)` after signing a sweep.

## 2. Statement

Given public `(vh, rootI, rootS, cR)`, the prover knows the leaves `(id, amt)` of both trees, the reserve
and the salt, such that:
- every `amt` is 0 (padding) or a power of two < 2^64 (a valid denomination);
- `rootI` and `rootS` are Poseidon sum-tree roots, with `leaf = P(id, amt)` and
  `node = P(hL, hR, sL + sR)`;
- `outstanding = ΣI − ΣS ≥ 0`, range-checked;
- `reserve ≥ outstanding`;
- `cR = SHA-256(u64be(reserve) ‖ salt)`, top 3 bits cleared.

**Skeleton parameters:** 2^3 = 8 leaves per tree, recomputed in full. No epoch append. No id
distinctness.

**The real statement adds:**
- each root appends to the previous epoch's (MMR frontier, private);
- the previous roots are public leaves, checked by the program against the RECUR state;
- distinct ids (a sorted or indexed-Merkle non-membership).

Without distinctness, the mint can append the same Y twice to inflate ΣS.

**What this does NOT remove (inferred, as in FEASIBILITY 2.2):**
- omission (issuance left out of tree I);
- fabricated spent entries (fake Ys are indistinguishable).

Only users checking their own inclusion catch the first, and nothing catches the second without
deposit counting (design 2). It removes trust in L reading the DB honestly, and malformed trees.

In the real build, vh, rootI, rootS, cR and the previous roots are leaves of the SHA-256 public-values
Merkle root (`circuits/public_merkle.circom`), with vh at leaf 0.

## 3. What must be written

| Part | What | Lands in |
|---|---|---|
| (a) circuit | `private_solvency.circom` (this dir), grown to: MMR append from a frontier; indexed-Merkle distinctness; per-keyset trees; `PublicMerkleRoot` | this dir, then simple-groth16 `circuits/` or a shepherd-demos `zk/` dir |
| (b) Simplicity wrapper | A `sweep_zk` path in a fork of cashu-reserve. It: replaces `chk_liab` + `chk_fresh` + `chk_floor` with the Groth16 verifier (logical-payment binding); recomputes `cR = SHA(u64be(rest) ‖ salt)` and the public-values root; checks the previous roots against the RECUR state; stores the new roots in the successor state. Needs 32-byte state fields (shared with 03/05). Probably also checks the mint's BIP340-signed epoch manifest naming the roots (design 0). | `~/cashu-simplicityos/overlay/shepherd-demos/simplicity-runner/src/demos/cashu_reserve.rs` (or a new file), `recur.rs` |
| (c) client prover | An **L service** that reads cdk-mintd's DB (blind signatures and proofs per epoch), maintains the Poseidon MMRs, and builds the witness. Then the groth16-gate prover tool (rapidsnark at this size). | new `~/cashu-simplicityos/processor/liabilities_prover/`; the shared prover tool |
| (d) engine / co-signer | The ZK ceiling tier (about 55–60M mWU). Groth16 verify cost doesn't depend on circuit size. | `simplicity-ark/src/lib.rs:52` (shared) |
| (e) wallet / app | The processor requests a proof before each sweep. A publisher for the signed receipts. Wallets (ark-cashu) check their own inclusion: they need Poseidon inclusion proofs served by the mint. | `processor/arkoor_processor.py`, `ark-cashu` |
| (f) CDK | Reading the DB needs no CDK change. **Flag:** putting a Poseidon root in the NUT #388 manifest (it uses a SHA-256 sum-MMR), and serving inclusion proofs to wallets, are spec/CDK changes on the mint side. That is outside Bark-client-only scope, though still not captaind. | cashubtc/nuts #388, cdk |

## 4. Demo vectors (in `inputs/`; expected results, **not yet run**: see 5)

The skeleton: issued amounts {64, 32, 16, 8, 4, 2, 1, 0}, so ΣI = 127; spent {32, 8}, so ΣS = 40;
outstanding = 87.

- `accept_covered`: reserve 100. **Accepted**.
- `accept_exact`: reserve 87. **Accepted**.
- Each accept with rootI tampered: **rejected** at verify.
- `reject_undercovered`: reserve 86. No witness.
- `reject_bad_denomination`: an issued amount of 3. No witness.
- `reject_spent_exceeds_issued`: ΣS = 136 > ΣI. No witness.

## 5. Measured

| | |
|---|---|
| Constraints, DEPTH 3 (8 + 8 leaves) | **38,492**, of which the cR SHA-256 (320-bit message) is about 30k |
| Constraints, DEPTH 6 (64 + 64 leaves; compile only) | **101,890**, so about **566 constraints per leaf** (Poseidon leaf + node + denomination) |
| DEPTH 10 (1,024 + 1,024 leaves; compile only) | **1,188,618**, read from the r1cs header. `snarkjs r1cs info` ran out of node heap on the 540 MB r1cs, which was then deleted. |
| Local ptau 2^16 / setup / prove | **Not done.** `powersoftau prepare phase2` at 2^16 was still running after about 16 min, sharing the CPU with other agents' ptau runs, so I stopped it under the 10-minute rule. Vectors not run. |

To prove: `PTAU_K=16 ./build.sh` on an idle machine, or point it at a downloaded Hermez
`powersOfTau28_hez_final_16.ptau` copied to `build/pot_final.ptau`. The script skips ptau generation
when that file exists. Expected prove time is about 2–4 s in snarkjs at 38k constraints (inferred).

**Extrapolated (inferred):**
- 1,000 operations per epoch is about 0.6M constraints plus the MMR frontier, plus about 0.2–0.4M for the
  SHA public-values root. That's about 1M, consistent with FEASIBILITY's 0.7M.
- Proving takes 30–60 s in snarkjs, about 5 s in rapidsnark (FEASIBILITY 1.6, inferred). That's fine
  for a sweep, which is rare and operator-initiated.

Commands: `./build.sh` (compile, info, ptau 2^16, setup, prove, vectors). The scaling variants are in
`build/scale/`; they are `private_solvency.circom` with `PrivateSolvency(D)`.

## 6. Dependencies

- **groth16-gate:** all four parts (binding mode, Bitcoin pruner, prover tool, ceiling tier).
- **Design 0 (native epoch manifest, no ZK):** should ship first (FEASIBILITY 2.2).
- **RECUR 32-byte state:** shared with 03 and 05.
- **03:** its `hL` input can become this proof's output. Composition: 02 proves "outstanding ≤ reserve"
  at sweep time; 03 then doesn't need L at all.

## 7. Estimate and verdict

- **Effort (inferred):**
  - circuit with MMR + distinctness: 2–3 weeks;
  - L service + DB export + Poseidon MMR: 1 week;
  - wrapper path: 1 week;
  - receipts + wallet inclusion checks: 1 week;
  - total **about 5–6 weeks after groth16-gate and design 0**.
- **Top risks:**
  - **Soundness gaps that ZK can't close:** omission, fake spent entries, and duplicate Y without a
    distinctness proof.
  - Poseidon vs NUT #388's SHA-256 MMR (a spec clash).
  - Ceremony per circuit change.
  - vh brute-force leak if vh is published (fixed by pairing it with a random leaf).
- **Verdict: 🟡 needs work.** The core constraint system is small and measured. The hard parts are
  the epoch MMR, distinctness, and the mint-side data path.
