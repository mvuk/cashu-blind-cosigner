# simplicityos-zk

A blind, universal co-signer for Bark: SimplicityOS 🌸 runs a Groth16 verifier
(BlockstreamResearch `simple-groth16`), and the co-signer signs only when a valid
proof is given.

Only the Bark client side changes: the wallet, shepherd-bark, the shepherd co-signer, and
the SimplicityOS engine and its extensions. **The Ark server (captaind) stays stock.**

## Why

Today a SimplicityOS co-signer reads the program it enforces. It sees every rule of a
Cashu mint's reserve, a payroll or an auction, and every coin and transaction it signs
for.

Here, each app's rules become a zero-knowledge proof. The co-signer checks the proof
without learning the rules. It becomes one generic, lightweight service that can't tell
one app from another. At the last level, it doesn't even see the transaction it signs.

The Ark server already sees every VTXO and still does. What improves is what the client
reveals to everyone else.

## Where it sits: Christian Lewe's SimplicityOS architecture

This builds on the architecture Christian Lewe designed, as shown in the Seoul deck
("Architecture of SimplicityOS 🌸") and specified in shepherd's `OS-DESIGN.md`:

- **One OS core** (keys, exits, signing, the Ark view);
- **swappable engine cartridges** behind `engine-api/1`, with the contract
  `evaluate(commitment, view, witness) → accept / refuse + cost`. Engines hold no keys,
  do no I/O and are deterministic;
- **the libsimplicity C kernel** underneath the 🌸 engine.

`OS-DESIGN.md` §5 already anticipates this project: *"A third engine (another covenant
language, a zkVM verifier) would plug in exactly the same way."*

| Level | Where it lands in the architecture |
|---|---|
| 0 and 1 | **Inside the 🌸 engine, unchanged.** The commitment is the CMR of a Groth16-verifier Simplicity program; at level 1, that program plus a salted policy commitment. The OS core, keys and engine API stay as they are; only the cost ceiling is tiered. |
| 1, fast path | **A new engine cartridge** (`zk/groth16-bn254`), whose commitment is a hash of the verifying key and the policy commitment. It evaluates natively (0.93 ms measured) under the same `engine-api/1` contract. Alternatively, a pairing-check jet in the libsimplicity kernel, which gives a new 🌸 engine ID. |
| 2 | **A new `engine-api` version and `ark-cosign` routes.** The OS core no longer builds a view for the engine: it passes a blinded challenge and the policy commitment, and signs a blind partial. Keys stay in the OS core, and the engine stays pure (it checks the proof). See `projects/15-blind-cosigner/DESIGN.md`. |

## Roadmap

Each level builds on the one before.

| Level | What the co-signer can't see | What gets built | Status |
|---|---|---|---|
| **0. groth16-gate** | nothing new: it checks a proof, and the program is visible | A Groth16 verifier in Bitcoin-environment Simplicity, bound to the spend, run by our engine with a raised cost ceiling. The basic piece every program can include. | ✅ **works**: CMR `2a55c6df…`, 48,956,200 mWU, ~35 ms in the shepherd C engine; redirect, tampering and the 40k ceiling refused; co-signer signs on accept |
| **1. App-blind universal verifier** | which app or policy is running | **One fixed circuit**: a universal policy circuit (a small policy language, e.g. k-of-n, limits, allow-lists, time windows), with the policy private and committed under a salt. There is one verifying key, so every coin runs the same verifier (48.96M mWU measured). A verifying key placed in the witness does *not* hide the app: the co-signer reads the witness, and δ fingerprints the circuit (projects/14). | 🚧 **circuit + proofs work**: 207,879 constraints, 5.9 s prove; the Cashu and payroll verifiers are byte-identical except the pinned commitment; over-cap spend has no proof |
| **1b. Any-app** | as level 1, for any program | A zkVM (RISC Zero / SP1) with one fixed Groth16 key, plus a wrapper guest that publishes only `H(salt‖imageID)` and `vh`. Real RISC Zero and SP1 test proofs verified against converted keys; about 55.2M mWU (RISC Zero, 2 inputs). Proving is heavy: minutes, x86/docker. | evaluated |
| **2. Blind signing** | the transaction and the VTXOs too | Blind Schnorr co-signing. A proof shows that the hidden message is the sighash of a transaction satisfying the committed policy, and that the blinded challenge matches it. | ✅ **works**: blind Schnorr co-signing with a 647,257-constraint proof (42 s prove, snarkjs) checked by the same SimplicityOS engine (35 ms, 48,958,857 mWU); the co-signer signs a blinded challenge, the unblinded BIP340 signature verifies (libsecp256k1) on the hidden transaction; no m, R', s', α, β or destination in its view; sessions unlinkable. One open nonce per co-signer key (the ROS fix) in the co-signer's own persistent nonce store; real payments with change (2 outputs, change back to the coin's own script, amounts summing to the coin's value) in `level2-blind/nested/change` (1,004,018 constraints) and `level1-universal/change` (208,866). Not yet: cryptographer review, per-checkpoint signatures, the flat circuit's commit-before-nonce (level2-blind/README.md) |
| **Blind Cashu reserve** (parity with [cashu-simplicityos](https://gitlab.com/matthewvuk/cashu-simplicityos) M1–M3, no FROST) | the mint's melts, reserve balance, liabilities and rule parameters | The reserve rules as hidden ZK policy: melt cap, velocity window (state S advances only on a signed melt), sweep to a cold vault, solvency floor from a signed liabilities record L (≤ 600 s old), quote-key Q / operator Op authorisation, recovery exit. A real CDK mint (`cdk-mintd`, gRPC payment processor) in front. | ✅ **works on regtest, on-chain dev backend**: circuit `level2-reserve` 17/17; M1 24/24 (`integration-mint/run-m1.sh`); M2/M3 with a real CDK mint 25/25 (`integration-mint/m2m3/go.sh`); a co-signer refusal leaves the user's ecash unspent. ✅ **on real Ark VTXOs (regtest, stock captaind)**: a melt with change takes 4 blind co-signatures (ownership, VTXO → checkpoint with the reserve rules, payment, change), with circuits `vtxo_reserve` (1,098,375), `cp_reserve` (1,034,418) and `own_policy2` (682,796), 37/37 witness vectors. Deposit, recovery pre-signature, a 100k melt with 200k change back to the reserve, and a co-signer blindness scan: 7/7 (`integration-mint/ark/route/run-ark-melt.sh`, receipt `integration-mint/ark/receipts/arkmelt-20261106-141118`). 🚧 M1 and M2/M3 on the Ark backend next |

**On real Bark (regtest, stock captaind, client-side changes only):** level 0 15/15, level 1 19/19, level 2 blind 17/17 (`integration/run-l*.sh`); every co-signer signature in the level 2 run is blind.

**Tests:** `nix develop -c python3 tests/run.py`: levels 0–2, nested, change, unit vectors, security and reproducibility; transcripts in `tests/out/`, scope map in `tests/SCOPE.md`.

### Level 0 steps

1. **Bitcoin pruner:** upstream rust-simplicity, which executes Bitcoin jets, spliced with
   our Bitcoin jet CMR and cost tables (`vendor/rust-simplicity-btcexec`).
2. **Binding:** a mode in simple-groth16's generator that ties the proof to the spend's
   outputs or logical payment, instead of Elements' `sig_all_hash`.
3. **Real proof:** circom + snarkjs, with the binding value as public leaf 0.
4. **Engine:** run in the shepherd C engine with a ZK cost-ceiling tier. The measured
   cost is 48.96M mWU against today's 40M ceiling.
5. **Test cases:** accept, tampered proof, wrong payment, over the default ceiling.

### After level 0

- **Applications** (`projects/`): pay-for-a-proof, private proof of solvency for Cashu
  mints, anonymous guardians, hidden drain limits, an unlinkable per-user rate limit,
  sealed-bid auctions, credentials, private collateral, and others. Each folder has a
  first-look README and a skeleton circuit.
- **Speed:** a pairing-check jet. Every coin runs the same verifier, so one jet speeds up
  everyone: about 68 ms interpreted vs about 1 ms native.

## Layout

| Path | Contents |
|---|---|
| `FEASIBILITY.md` | Feasibility of Bark + SimplicityOS + simple-groth16: general, Cashu mints, other apps, upstream, roadmap |
| `flake.nix` | `nix develop`: circom, snarkjs, circomlib (pinned to simple-groth16's lockfile), node 22, python3, Rust |
| `toolchain/` | npm lockfile for snarkjs and circomlib |
| `vendor/rust-simplicity-btcexec/` | rust-simplicity with Bitcoin jets that execute (see PROVENANCE.txt) |
| `experiments/g16port/` | The first port test: toy verifier in our Bitcoin C engine |
| `projects/` | One folder per application or design |

## Sources

**Local:**
- `~/simple-groth16`
- `~/cashu-simplicityos`
- `~/asia-talks/repos/shepherd/plugins/shepherd-simplicityos`
- `~/asia-talks/source/matthewvuk_shepherd-*`

**Upstream:**
- https://github.com/BlockstreamResearch/simple-groth16
- https://github.com/BlockstreamResearch/rust-simplicity
