# 03-committed-reserve-state

_2026-11-05, shallow first look. **Measured** = run on this Mac. **Read** = read in code/docs.
**Inferred** = reasoned, not tested._

## 1. Goal

Today cashu-reserve carries its RECUR state `(melted_in_window, window_start, bal)` in clear in the
coin's key tweak, and the co-signer reads it on every spend (read: `cashu_reserve.rs`, `recur::kit`
fields `spent, ws, bal`). The goal: carry only `hOld = Poseidon(melted, ws, total, salt)`, prove each
melt or sweep moves it correctly, and spread the reserve over many coins so the total is hidden.

**Hidden from the co-signer:**
- the window counter and window start;
- the liabilities figure (L signs `hL = Poseidon(liab, lt, lsalt)`, not `liab`);
- the reserve *total* across coins, but only if the co-signer can't enumerate the coins (see below).

**What the co-signer still sees per spend (honest list):**
- x and the destination (the logical payment);
- the spent coin's value and its change `rest`, so that coin's balance;
- the clock time t;
- the path (melt vs sweep). Sweep goes to the cold vault, so it's visible either way;
- the CMR;
- the successor key, which links each coin's chain from spend to spend;
- the number of reserve spends and their timing.

**The total is weakly hidden at best (inferred):**
- the co-signer co-signs every **refresh** of every reserve coin, and so sees all of them and their
  values each round;
- Q, Op and mint_id are program constants or native-checked keys, so all of a mint's coins share a CMR or
  key and can be linked.

Hiding the total needs:
1. a mint-agnostic CMR (params inside commitments);
2. per-coin unlinkable authorisation, e.g. Q's signature verified in-circuit: secp256k1 Schnorr on BN254
   is roughly 1M+ constraints (inferred);
3. refreshes the co-signer can't group.

That is research.

**Public:** nothing extra. Ark VTXOs aren't public.

## 2. Statement

Given public `(vh, x, t, isSweep, hOld, hNew, hL)`, with policy constants
`MCAP=200k, WCAP=300k, WLEN=3600, MAXAGE=600` (cashu-reserve's fixtures, as template params), the prover
knows `(melted, ws, total, salt, salt', liab, lt, lsalt)` such that:
- `hOld = Poseidon(melted, ws, total, salt)` and `hL = Poseidon(liab, lt, lsalt)`;
- `roll = (t ≥ ws + WLEN)`; `melted' = roll ? x : melted + x`; `ws' = roll ? t : ws`; `melted' ≤ WCAP`;
- melt: `x ≤ MCAP`;
- `0 < x ≤ total`; `total' = total − x`;
- sweep: `t ≤ lt + MAXAGE` and `liab ≤ total'`;
- `hNew = Poseidon(melted', ws', total', salt')`;
- all values are u64.

The program, natively:
- checks K's signature on t;
- for a melt, checks Q's signature over (mint_id, vh, quote_id), as today;
- for a sweep, checks Op's signature, the cold-vault destination, and **L's BIP340 signature over hL**;
- checks `x ≤ coin value`;
- checks hOld is the spent coin's state and derives the successor key from hNew.

`vh` is leaf 0; in the real build all 7 values are leaves of the SHA-256 public-values root.

**The multi-coin state problem (inferred, unresolved):** the window counter and total are global, but
each RECUR coin carries its own state. A single linear carrier is needed so that an old `hOld` can't be
reused on two coins. Options:
- (i) a dust "state coin" co-spent with each reserve coin. This needs 2-input arkoor and a program that
  reads the other input; Bark support is not checked;
- (ii) partition the caps per coin (cap/k each), which loses the global semantics;
- (iii) keep one coin, which hides the counter and liabilities but not the balance.

The skeleton is (iii)-compatible, and (i) with the total as a counter.

Deposits (mints) add coins: a missing "absorb" path (`total' = total + d`, with d visible) is needed.
Otherwise `total` drifts from reality. Understating is conservative for melts, but the sweep floor then
binds on a wrong number.

## 3. What must be written

| Part | What | Lands in |
|---|---|---|
| (a) circuit | `committed_reserve_state.circom` (this dir) plus the `PublicMerkleRoot` wrapper | this dir, then simple-groth16 `circuits/` or a shepherd-demos `zk/` dir |
| (b) Simplicity wrapper | A fork of `cashu_reserve.rs`. State becomes one 32-byte field; Groth16 verifier call; 7-leaf SHA root; native Q/Op/K/L checks (L now signs hL); successor key from hNew; new `absorb` path | `~/cashu-simplicityos/overlay/shepherd-demos/simplicity-runner/src/demos/` (new file); `recur.rs` (256-bit state field) |
| (c) client prover | The groth16-gate tool, plus state-preimage storage and salt rotation | shared prover tool; `~/cashu-simplicityos/processor/arkoor_processor.py` |
| (d) engine / co-signer | The ZK ceiling tier (about 55–60M mWU) | `simplicity-ark/src/lib.rs:52` (shared) |
| (e) wallet / app | The L service signs hL (it must hand liab and lsalt to the processor privately); the processor tracks the state preimage; for option (i), multi-input arkoor support in the reserve wallet | `processor/`, the L service, shepherd-bark (if 2-input) |
| (f) CDK | None | — |

## 4. Demo vectors (in `inputs/`)

- `accept_melt`: melted 100k, x 150k inside the window. **Accepted**.
- `accept_melt_after_roll`: melted 250k, t = ws + 3600, so the window rolls and x 150k is allowed. **Accepted**.
- `accept_sweep`: total 700k, x 100k, liab 550k, record 100 s old. **Accepted**.
- Each accept with hOld tampered: **rejected** at verify.
- `reject_melt_over_cap`: x 250k > 200k. No witness.
- `reject_window_cap`: 150k + 200k > 300k. No witness.
- `reject_sweep_floor`: liab 650k > total' 600k. No witness.
- `reject_sweep_stale_liab`: record 1000 s old > 600. No witness.

## 5. Measured

| | |
|---|---|
| Constraints (skeleton, no SHA root) | **1,766** (wires 1,762; 5 public inputs + 3 outputs) |
| Local ptau 2^11 | 23 s |
| Groth16 setup | 17 s |
| Witness / prove (snarkjs, including node start-up) | about 100 ms / about 510 ms |
| Vectors | 10/10 as expected |

With the 7-leaf SHA public-values root, about **415k** constraints (inferred). Folding the six non-vh
values into one SHA leaf gives about 120k.

Commands: `./build.sh` (or `PROVE=0 ./build.sh`).

## 6. Dependencies

- **groth16-gate:** all four parts (binding mode, Bitcoin pruner, prover tool, ceiling tier).
- **RECUR 32-byte state:** shared with 05.
- **02-private-solvency:** can replace L's signed `hL` with the liabilities proof's output, which would
  remove L as a trusted signer.
- **05:** the same circuit with T secret. Merge them.

## 7. Estimate and verdict

- **Effort (inferred):**
  - single-coin version (state hidden, balance visible): about 2 weeks after groth16-gate;
  - multi-coin with a state coin: plus 2–3 weeks, and depends on 2-input arkoor;
  - total hidden from the co-signer: research.
- **Risks / open questions:**
  - Refresh and key/CMR linkage defeat total-hiding.
  - The multi-coin linear state carrier.
  - The absorb path for deposits.
  - L must sign a commitment instead of a number, so L's service changes.
- **Verdict: 🟡 needs work** for hidden counter + liabilities on one coin; **🔴 research** for hiding
  the reserve total from the co-signer.
