# 01 pay-for-a-proof (the smoke test; "anonymous bounty")

_First look, 2026-11-05. **Measured** = run on this Mac. **Read** = read in code or docs.
**Inferred** = reasoned, not run._

## 1. Goal

Pay a bounty coin to whoever proves they know `x` with `C(x) = 1` (start: `Poseidon(x) = H`;
variant: a factoring puzzle `a·b = N`), with the proof bound to the logical payment `vh`, so a
copied proof can't redirect the payout. The claimant can be paid to a fresh key.

- **Hidden from the co-signer, captaind and anyone who sees the witness:** `x` (the answer).
  In `htlc-claim` and `pow-bounty` the preimage or nonce is revealed; here it isn't.
- **Hidden in effect:** who the claimant is, if they claim to a fresh key. That is
  ordinary Ark, not ZK.
- **Still visible:** the amount, the payee script, the logical payment, which circuit (the
  CMR / verifying key) and which bounty (`H`, a program constant).

## 2. Statement

| | |
|---|---|
| Statement | I know `x` with `Poseidon(x) = H`, and this proof is for the payment `vh` |
| Public signal (one) | `root` = SHA-256 Merkle root of `[vh, H]` at depth 1, with the top 3 bits cleared (the `public_merkle.circom` convention) |
| Leaf 0 | `vh = sha(sha(u64be values) ‖ sha(sha(spk_i)…))`: the RECUR logical-payment hash, equal to the Bitcoin-env `outputs_hash` of the logical view (read: `bitcoin/env.c:147-164`; `cashu_reserve.rs` `view`) |
| Leaf 1 | `H`. **It must be a program constant, not a witness sibling.** The generator's `root_check` takes siblings from the witness (read: `binding.py`). If `H` came from the witness, anyone could prove `Poseidon(x') = H'` for their own `x'` and take the coin. |
| Private witness | `x` (variant: `a`, `b`) |

One verifying key serves every Poseidon-preimage bounty: only `H` changes, and it lives in
the program. A new `H` is a new CMR but needs no new ceremony (inferred).

## 3. What must be written

| | What | Where |
|---|---|---|
| (a) circuit | `circuits/pay_for_proof.circom` (done, skeleton); variant `pay_for_factor.circom` (done) | this dir, then `~/simple-groth16/circuits/` or a shepherd-demos subdir |
| (b) Simplicity wrapper | Generator mode "logical payment": leaf 0 = the `outputs_hash` jet instead of `sig_all_hash`, and **the sibling `H` as a constant** (`root = SHA(outputs_hash ‖ H)`, about 14.5k mWU). Plus the usual pre-checks: one output of the whole value (as in `pow-bounty`'s `chk_all`), and a `renew` path. The simplest form is two leaves: `claim` = the generated verifier (stub replaced), `renew` = `RENEW`. | `~/simple-groth16/groth/core/binding.py` (new mode), `groth16/verifier.py`; splice like `simplicity-runner/src/demos/shrincs_signer.rs` does |
| (c) client prover tool | `vh` from the planned view → witness → `snarkjs groth16 prove` → `tools/groth16_snarkjs.py witness` → prune → `SMPL\x01` envelope | new `simplicity-runner/src/demos/groth16_gate.rs` (`plan()` shells out like shrincs does), later a shepherd-bark command |
| (d) engine / co-signer | A ZK ceiling tier for this CMR, at about 55k WU (measured need: 48,957 WU). For the demo, one constant (`simplicity-ark/src/lib.rs:52`); properly, a per-CMR tier. Also make the bound search a single probe (about 414 ms saved). | `~/asia-talks/repos/shepherd/plugins/shepherd-simplicityos/simplicity-ark` |
| (e) wallet / app | none for the demo; later, "claim bounty" in the wallet | shepherd-bark |
| (f) CDK | none | none |

**Bitcoin pruner:** vendored rust-simplicity-btc can't execute Bitcoin jets, so it can't
prune (`bitcoin.rs:6443`, FEASIBILITY 1.9). Either route core jets to simplicity-sys
(1–2 days), or, for the demo, use the existing Elements-copy prune path from
`experiments/g16port/harness/src/bin/prune.rs`. That works only while the pruned branches
don't depend on Bitcoin-only jets (inferred).

### Exact steps to a regtest `groth16-gate` demo in shepherd-demos

1. **Binding mode** (about 1 day). In `binding.py`/`verifier.py`: `--bind outputs-hash
   --const-sibling <H>`. Regenerate the verifier for this circuit's VK. Author it once (126 s
   parse, measured for the toy). Check the Bitcoin CMR with `experiments/g16port/btccmr`.
2. **Engine tier** (about 0.5 day). Raise the ceiling to 55,000 WU for the demo build, or a
   per-CMR tier. Record the default-tier refusal (`-34`) as a vector.
3. **Pruner** (1–2 days, or the stop-gap above).
4. **Runner** (about 1 day). `simplicity-runner/src/demos/groth16_gate.rs`, modelled on
   `pow_bounty.rs` (vectors, `plan()` with `"search"` → prove for the live `outs`) and
   `shrincs_signer.rs` (load precompiled program text, splice, grade at a tier). Register
   it in `demos/mod.rs`.
5. **Demo dir.** `demos/groth16-gate/`, with:
   - `DEMO.md`;
   - `demo.toml` (cells `simplicity-off` and `simplicity-on`, `env = "btc-env"`);
   - `vectors.json` (below);
   - `e2e.sh` (the dispatcher, copied from pow-bounty);
   - `simplicity/e2e.sh`, copied from `pow-bounty/simplicity/e2e.sh`, with the nonce search
     replaced by a proof made at emit time for R's live VTXO script.
6. **Run.** `harness/oracle.sh groth16-gate simplicity-off`, then `harness/run.sh
   groth16-gate simplicity-off` and `simplicity-on` (2-of-3 FROST: each member re-runs the
   68 ms verify).

## 4. Demo vectors

| id | Case | Expect |
|---|---|---|
| GG-001 | the proof for R's payment, paid to R (fresh key) | accept |
| GG-002 | the same proof, output paid to EVIL (front-run) | refuse (`vh` differs). **Measured** with snarkjs on the input-bound variant (see 5); the engine run is still to do |
| GG-003 | one proof bit flipped | refuse (-38, jet failed; measured for the toy in FEASIBILITY) |
| GG-004 | a valid proof for a different `H'` (the prover's own puzzle) | refuse (the program's constant `H`) |
| GG-005 | skim: 20,000 to R and 1,000 to EVIL | refuse (`chk_all`, plus `vh` differs) |
| GG-006 | the GG-001 request at the default 40k WU ceiling | refused before running (-34) |
| GG-010 | keyless renew / renew to EVIL | accept / refuse |

Wrong `x`: no proof can be made. **Measured:** witness generation fails on `Poseidon(x) ≠ H`.

## 5. Measured

| Circuit | Constraints | Notes |
|---|---|---|
| `pay_for_proof` (Poseidon(1) + depth-1 SHA binding) | **60,259** | Poseidon(1) alone: 213. The binding (one SHA-256 node, 2 blocks) is about 99.6% |
| `pay_for_factor` (two 64-bit ranges + `a·b = N` + binding) | **60,303** | |

| `pay_for_proof_input` (Poseidon(1) + `vhm`, `H` as 2 public inputs; `--sighash-input`-style binding) | **214** | Costs the verifier about 2 extra public inputs (about 12–13M mWU) instead of the 60k constraints |

**Measured, binding:** the tree-bound circuit's witness root equals the Python root
SHA(vh ‖ H) & (2^253 − 1). That's the same computation as `binding.py`, so the circuit and the
program agree on leaf order and masking.

**Measured, tree-bound circuit:** wrong `x` gives witness generation failure (assert).
**Not proven:** a local `prepare phase2` at 2^16 ran more than 10 min (CPU shared with other
jobs), so it was stopped, and the Hermez 2^16 ptau URLs return 403. Inferred prove time is
about 1–3 s (FEASIBILITY 1.6). To prove it, drop a 2^16 ptau at `build/pot16.ptau` and rerun.

**Measured, input-bound variant** (local 2^10 ptau, toy zkey):

| Case | Result |
|---|---|
| prove | 0.96 s wall (snarkjs, mostly node start-up) |
| verify, accept | OK |
| redirect: the same proof against EVIL's `vh` | Invalid proof |
| tampered `pi_a` | rejected (commitments not valid) |
| other bounty `H'` | Invalid proof |

```sh
cd ~/simplicityos-zk && nix develop -c bash projects/01-pay-for-a-proof/build.sh
```

`build.sh` does the following:
- compiles all three circuits;
- computes `H = Poseidon(123456789)` via a helper circuit;
- builds the accept, redirect and wrong-`x` inputs (`tools/vectors.py`; `vh` from a
  synthetic 1-output view);
- checks the tree-bound witness (root versus Python, wrong `x`);
- proves the tree-bound circuit only if `build/pot16.ptau` exists;
- proves and verifies the input-bound variant with a local 2^10 toy ptau, plus the redirect,
  tampered and other-`H` rejects.

## 6. Dependencies

- Shared infra: the binding mode (step 1), the Bitcoin pruner, the ZK ceiling tier, and the
  client prover tool. These are FEASIBILITY roadmap steps 1–5. This project *is* that path.
- Every other project reuses its binding mode, tier and prover tool.
- No other project is needed.

## 7. Effort, risks, verdict

- **Effort:** about 4–6 days to a regtest demo (inferred, consistent with FEASIBILITY Part 5).
- **Risks and open questions:**
  - `H` as a constant sibling: easy to get wrong, and wrong means the coin is free to anyone.
  - The pruner gap.
  - 68 ms × each panel member.
  - The ptau/zkey here are toys; a real bounty needs a phase-2 ceremony (or fflonk at about
    2.5× cost).
  - `vh` must be computed client-side from exactly the logical view the co-signer will
    build. The co-signer's tip-height locktime isn't in `outputs_hash`, so the binding is
    unaffected by it (read: `env.c`).
- **Verdict: 🟢.** Smallest circuit, no protocol change, a direct port of `pow-bounty`.
