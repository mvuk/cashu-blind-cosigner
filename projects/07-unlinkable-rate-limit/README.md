# 07 · Unlinkable per-user rate limit across coins

_2026-11-05 first look. Tags: **[measured]** run on this Mac · **[read]** read in code/docs · **[inferred]** reasoned, not tested._

## 1. Goal

A shared co-signer enforces "this user's total spend across all their coins in each epoch is at most `cap`" without learning which coins belong to which user.

- **Hidden from the co-signer and the public:** which coins belong to the same user, and which registered user is spending.
- **Still visible:**
  - every spend's amount and outputs, and `vh`;
  - the epoch, and the timing of each spend;
  - that the spender is *some* registered user;
  - the per-spend nullifier;
  - the CMR.
- **Not hidden from the Ark server [inferred]:** its own view of rounds, arkoor chains and VTXO keys. ZK only removes the co-signer's linkage (FEASIBILITY 1.7).

## 2. Statement

The running total has to be kept without linking spends. There are two designs, and both are measured.

**S: per-epoch slot nullifiers** (RLN without secret shares), `circuits/rl_slots.circom`. Parameters: user tree D = 10, N = 16 slots, 64-bit amounts.

- **Statement:**
  - `Poseidon(secret)` is in `userRoot`;
  - `slot < N`;
  - `nf = Poseidon(secret, Poseidon(epoch, slot))`;
  - `amount ≤ capPerSlot`, where `capPerSlot = cap / N`.
- **Public:** `vh_hi`, `vh_lo`, `userRoot`, `epoch`, `amount`, `capPerSlot`; output `nf`.
- **Private:** `secret`, `slot` and the path.
- **Co-signer:** refuses any `nf` it has already seen in this epoch. At most N spends of at most cap/N each, so the total is at most cap.
- **Cost:** granularity.
  - A spend above cap/N needs several slots: either several proofs, or an m-slot circuit with m nullifiers (about 0.5k constraints per extra slot [inferred], but m public `nf`s, §6).
  - Many small spends burn slots.

**C: private running-total note chain**, `circuits/rl_chain.circom`. Parameters: user tree 10, note tree 16 (65k spends per epoch), 64-bit amounts.

- **Notes:** the user holds `note = Poseidon(secret, epoch, total, salt)` in the co-signer's per-epoch append-only note tree.
- **Statement:**
  - **First spend of the epoch:** `nf = Poseidon(1, secret, epoch)` and `oldTotal = 0`.
  - **Later spends:** the old note is in `noteRoot`, and `nf = Poseidon(2, secret, oldNote)`.
  - `oldTotal + amount ≤ cap`.
  - Output `newNote = Poseidon(secret, epoch, oldTotal + amount, newSalt)`.
- **Public:** `vh_hi`, `vh_lo`, `userRoot`, `noteRoot`, `epoch`, `amount`, `cap`; outputs `nf`, `newNote`.
- **Private:** `secret`, both paths, `isFirst`, `oldTotal`, `oldSalt`, `newSalt`.
- **Co-signer:** stores `nf`, appends `newNote`, and accepts the last R note roots.
- **Exact cap,** but it carries more state (below).

**Where the state lives [inferred]:**
- **Not in RECUR state.** The coins are separate, and the point is that they share nothing visible. A per-coin state can't hold a cross-coin total.
- **The nullifier set (S and C) and the note tree (C) must be global, so they live in the co-signer.** That is new persistent co-signer state, per epoch and prunable after the epoch closes.
- **With a FROST panel, every member must see the same set,** or a user can spend the same slot at two members. That needs a replicated, consistent store, which is the hard part.
- **Client side:** the wallet keeps `secret`, the slots it has used, and (C) the current note and salt. If they are lost mid-epoch, the user is locked out until the next epoch. That's safe.

## 3. What must be written

| | What | Where |
|---|---|---|
| a | Circuit S or C. Harden, and fold the public values (§6). | here |
| b | Simplicity wrapper: a "rate-limited spend" policy shared by all registered users' coins. One CMR for everyone, so the CMR itself doesn't link. It recomputes `vh` and `amount` from the view outputs, gets `epoch` from the committed clock, runs the verifier, and exposes `nf` (and `newNote`) to the co-signer. | new demo `shepherd-demos/demos/rate-limit-zk/`, modelled on `subscription-pull/` (per-period caps, per coin) [read] |
| c | Client prover: slot or note bookkeeping, fetching paths, proving | shared groth16-gate tool plus a shepherd-bark wallet module |
| d | Co-signer: (1) a nullifier store per (CMR, epoch); (2) in C, a note-tree service with a recent-roots window; (3) `userRoot` from a co-signer-held registry. A root as a program parameter would change the CMR on every registration. (4) The engine has to hand `nf` and `newNote` from the program's public values to the store. That is new engine-to-co-signer plumbing, since today the program only accepts or rejects [inferred]. (5) The ZK ceiling tier. | `shepherd-cosigner/cosigner/src/` (`registry.rs`, `cosigner.rs`, `receipts.rs` are the natural homes [inferred]); `simplicity-ark/src/lib.rs:52` |
| e | Wallet: a Semaphore identity, registration, per-epoch slot or note state, and fresh VTXO keys per coin so Ark-level keys don't re-link the coins | shepherd-bark |
| f | CDK | none, unless the rate-limited users are mint melts, which is out of scope |

## 4. Demo vectors

Generated by `inputs/gen_inputs.js`: 50 users; `cap` 1,000,000 sat, N = 16, so `capPerSlot` is 62,500. All are **[measured]** at witness generation.

| Vector | Expect | Result |
|---|---|---|
| `S_accept_slot3_50k` | accept | ok |
| `S_reject_over_slot_cap` (70k) | reject | fails |
| `S_reject_slot_out_of_range` (slot 16) | reject | fails |
| `S_reject_unregistered` | reject | fails |
| S store-level: a second proof on slot 3, same epoch | reject at the co-signer | same `nf` (`S_accept_slot3_50k.expected.json`); store not built |
| `C_accept_first_spend_600k` | accept | ok |
| `C_accept_second_spend_300k` (total 900k) | accept | ok |
| `C_reject_over_cap_500k` (total 1.1M) | reject | fails |
| `C_reject_understated_total` (claims old total 400k) | reject | fails (note not in tree) |
| `C_reject_reset_as_first` (`isFirst` with total 600k) | reject | fails |
| C store-level: replaying the first spend (`isFirst`, total 0) | reject at the co-signer | same genesis `nf` (inferred) |
| replay: a valid proof against a flipped `vh_hi` | reject | `verify` false (`PROVE=1`) |

## 5. Measured

| Circuit | Constraints | Prove (snarkjs CLI, wall) |
|---|---|---|
| `rl_slots` (S) | **3,837** [measured] | **1.24 s** [measured] |
| `rl_chain` (C) | **8,420** [measured] | **1.85 s** [measured] (2^15 ptau) |

```sh
cd ~/simplicityos-zk && nix develop -c projects/07-unlinkable-rate-limit/build.sh
cd ~/simplicityos-zk && PROVE=1 nix develop -c projects/07-unlinkable-rate-limit/build.sh   # toy ptau 2^12 / 2^15 (shared in 04/ptau)
```

## 6. Dependencies

**Shared groth16-gate infrastructure:** binding mode, pruner, prover tool, and a ceiling tier (1 × about 49M mWU per spend).

**Binding is the real cost.** It was measured in 04: about 60k constraints per SHA node.
- S has about 4 non-`vh` publics (`userRoot`, `epoch`, `amount`, `capPerSlot`, `nf`).
- C has about 7.
- All of these must be packed into one SHA leaf, or passed as unbound inputs at about 6.4M mWU each. Otherwise the binding costs 10–50 times the circuit.

**From 04:** `Identity(D)`, `MerkleRoot`, `VhScope` (`../04-anonymous-guardians/circuits/membership_core.circom`), plus the JS helpers and build steps. S is 04 variant B with a slot-scoped external nullifier.

**C's note chain is the same machine as a hidden running tally,** so it is reusable by 13's aggregator-free variant.

## 7. Effort, risks, verdict

**Effort [inferred]:**
- **S:** about 2–3 weeks after groth16-gate. The circuit takes days. The co-signer nullifier store and the engine plumbing for public outputs take a week or more. Add registration and the wallet.
- **C:** plus 1–2 weeks for the note-tree service and private path retrieval.

**Risks and open questions:**
1. **Consistent nullifier state across a FROST panel.** This is the top risk. Without it, double-spending a slot is a race.
2. **Path retrieval in C leaks the note.** Asking for "the path of leaf i" links the spends. The client must download the whole epoch's leaves (65k × 32 B = 2 MB [inferred]) or use PIR.
3. **C serialises a user's spends.** The next spend needs the new note appended first.
4. **Sybil:** registration must be gated (KYC, deposit), which is outside ZK.
5. **Timing and amount correlation.** Amounts are visible, and distinctive amounts re-link coins.
6. **New co-signer state** is a departure from the request-scoped co-signer [inferred].

**Verdict: 🟡 needs work** for S: the circuit is trivial, and the work is the stateful co-signer store. C is 🟡/🔴: exact caps, but the private-retrieval and tree-service design is open.
