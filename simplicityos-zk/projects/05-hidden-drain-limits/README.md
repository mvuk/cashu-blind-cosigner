# 05-hidden-drain-limits

_2026-11-05, shallow first look. **Measured** = run on this Mac. **Read** = read in code/docs.
**Inferred** = reasoned, not tested._

## 1. Goal

The reserve's drain policy T = (per-melt cap, window cap, window length, floor) is secret, committed as
`hT = Poseidon(T, tsalt)`. Each spend proves it satisfies T and moves the window state correctly.
This generalises custody-policy's velocity/tier rules and cashu-reserve's 200k / 300k-per-hour limits.

- **Hidden from the co-signer (and anyone it leaks to):** the cap values, window length, floor, and the
  window counter (`melted_in_window`, `window_start`).
- **Hidden from the public:** all of it. Ark VTXO amounts aren't public anyway.
- **Still visible to the co-signer:** x, the destination, the change `rest`, the clock time t, the CMR,
  which taproot path ran, and `hT` (so it can tell when the policy changes).
- **Leak by observation (inferred, unavoidable):** every accepted spend shows `mcap ≥ x` and
  `floor ≤ rest`. Over time the co-signer learns lower bounds on the caps and an upper bound on the
  floor. Refusals aren't seen, because the client doesn't submit a spend it can't prove. Rotating the
  salt doesn't help, since the bounds are on the values.

## 2. Statement

Given public `(vh, x, rest, t, hT, hOld, hNew)`, the prover knows
`(mcap, wcap, wlen, floor, tsalt, melted, ws, salt, salt')` such that:
- `hT = Poseidon(mcap, wcap, wlen, floor, tsalt)`;
- `hOld = Poseidon(melted, ws, salt)`;
- `x ≤ mcap`;
- `roll = (t ≥ ws + wlen)`, `melted' = roll ? x : melted + x`, `ws' = roll ? t : ws`, and `melted' ≤ wcap`;
- `floor ≤ rest`;
- `hNew = Poseidon(melted', ws', salt')`;
- all values are u64 (range-checked).

`vh` is the binding leaf. In the real build the public values are leaves of the SHA-256 public-values
Merkle root: `vh` is leaf 0, then x, rest, t, hT, hOld, hNew. That's 7 leaves, depth 3, about 43.5k
mWU of SHA in the program (inferred from 14.5k/level). The skeleton exposes them as plain public
signals (hT/hOld/hNew as circuit outputs).

## 3. What must be written

| Part | What | Lands in |
|---|---|---|
| (a) circuit | `hidden_drain_limits.circom` (this dir) plus the `PublicMerkleRoot` wrapper | this dir, then `~/simple-groth16/circuits/` or a shepherd-demos `zk/` dir |
| (b) Simplicity wrapper | A new RECUR binding, `cashu-reserve-zk` (or `custody-policy-zk`). It: recomputes `vh` from (x, rest, dsh, ssh) as today; rebuilds the 7-leaf SHA root from vh, x, rest, t, hT, the current state hOld, and the witness hNew; runs the generated Groth16 verifier (logical-payment binding mode); checks K's clock signature on t (native); checks hT equals the coin's committed policy; derives the successor key from (hT, hNew). Needs a **32-byte state field** in the RECUR kit, which today carries u64 fields (`recur::state_t_def`, read). | `~/cashu-simplicityos/overlay/shepherd-demos/simplicity-runner/src/demos/` (new file), plus `recur.rs` for the 256-bit state |
| (c) client prover | Takes the logical view → vh; keeps T and the state preimage locally; runs witness → snarkjs/rapidsnark → `groth16_snarkjs.py witness` → prune → `SMPL\x01` envelope | the shared groth16-gate prover tool (shepherd-bark or a SimplicityOS extension) and the mint's `processor/arkoor_processor.py` |
| (d) engine / co-signer | A ZK ceiling tier (about 55–60M mWU) for this CMR; a one-probe bound check | `shepherd-simplicityos/simplicity-ark/src/lib.rs:52` (`COST_CEILING_MWU`), shared with groth16-gate |
| (e) wallet / app | The processor stores (T, tsalt, state, salt) and rotates the salt per spend. A **policy-change path** where admins (or Op) sign a new hT natively after a delay, like custody-policy's admin path. | `~/cashu-simplicityos/processor/`, demo `e2e.sh` |
| (f) CDK | None | — |

## 4. Demo vectors (in `inputs/`)

- `accept_melt`: T = (200k, 300k, 3600 s, floor 500k); melted 100k, then x = 150k, rest = 850k. **Accepted**.
- `accept_melt` with hT tampered: proof valid, public signal changed. **Rejected** at verify.
- `reject_over_melt_cap`: x = 250k > mcap. No witness.
- `reject_window_cap`: melted 200k + x 150k = 350k > wcap. No witness.
- `reject_below_floor`: rest = 400k < floor 500k. No witness.

For the end-to-end, add a wrong-payment case: a proof for vh₁ submitted with vh₂ (the program's leaf-0
check refuses it).

## 5. Measured

| | |
|---|---|
| Constraints (skeleton, no SHA root) | **1,682** (wires 1,684; 5 public inputs + 3 outputs) |
| Local ptau 2^11 (new + contribute + prepare) | 23 s |
| Groth16 setup + zkey contribution | 14 s |
| Witness / prove (snarkjs, including node start-up) | 106 ms / 535 ms |
| Vectors | 5/5 as expected (1 accept, 1 tamper reject, 3 constraint rejects) |

With the SHA-256 public-values root (7 leaves, 7 nodes at about 59k each) the circuit is about **415k**
constraints (inferred). The Merkle root, not the policy, dominates. A cheaper alternative (inferred): fold
x, rest, t, hT, hOld and hNew into one SHA leaf the program recomputes, giving 2 leaves and about 120k.
To be decided in groth16-gate.

Commands: `./build.sh` (compile, `snarkjs r1cs info`, local ptau, setup, prove, verify, vectors).
`PROVE=0 ./build.sh` compiles only.

## 6. Dependencies

- **groth16-gate (all of it):** logical-payment binding mode in `groth/core/binding.py`, the Bitcoin
  pruner, the prover tool, and the ZK ceiling tier. The verifier costs about 49M mWU (measured on the
  toy circuit; Groth16 verify cost doesn't depend on circuit size).
- **RECUR 32-byte state:** shared with 03.
- **Overlap with 03:** this circuit is 03 with T made secret and the total dropped. Build one circuit
  (secret T + committed state), not two.

## 7. Estimate and verdict

- **Effort (inferred):** circuit 1–2 days; RECUR binding + 32-byte state 3–4 days; processor and
  policy-change path 2–3 days; vectors/e2e 2 days. **About 2 weeks after groth16-gate.**
- **Risks / open questions:**
  - Observational leakage of the bounds (above).
  - The public-values root costs more than the policy logic. Pick the leaf layout early.
  - Who knows T? The mint's processor must hold it. If the processor is compromised, the attacker learns
    the limits but still can't exceed them.
  - The policy-change path needs an admin quorum and a delay, or the hidden policy can be swapped
    silently.
- **Verdict: 🟢 buildable now**, once groth16-gate lands. A small circuit; the same RECUR shape as
  cashu-reserve.
