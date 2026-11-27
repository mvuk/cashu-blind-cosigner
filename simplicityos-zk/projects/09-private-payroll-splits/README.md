# 09 · Private payroll splits

_First look, 2026-11-05. **Measured** = run on this Mac (M5). **Read** = read in code or docs. **Inferred** = reasoned, not tested._

## 1. Goal, what is hidden

**Goal.** One coin pays out by a split or waterfall rule. The co-signer approves only when the outputs
match terms committed as `C_T`, and it never sees the terms.

**What the co-signer and the Ark server always see (read, FEASIBILITY §1.7):** every output amount and
script, the coin value V, and which circuit is used. So for one payout they learn who got paid and how
much.

**What ZK actually hides (inferred). Be honest here: it is less than "the terms".**
- **Pro-rata shares: almost nothing.** For a simple split (`split-payment`, 50/30/20), `out_i / V`
  gives `bps_i` to within one sat of rounding. Hiding the rule hides nothing a calculator can't recover.
- **Waterfalls: the parts that didn't fire.** Caps or hurdles that weren't reached, the bps of tranches
  that took their cap, and the size of a cap that wasn't hit stay hidden. With a cap, `out_i = cap_i`
  reveals the cap only when it binds.
- **The relationships.** `C_T` doesn't say which script is senior, junior or residual, or which payee
  is an employee, contractor or fund. The co-signer sees N scripts and N amounts, not a rule table.
- **Future and unrevealed payees: only with the variable-count variant** (not in this skeleton). Payees
  who get 0 this period don't appear. The skeleton requires all N outputs to be present and nonzero.
- **Not hidden:** the identity of the scripts that get paid (use fresh per-payout scripts for that,
  which costs secp256k1 in-circuit, see §7), and the link between payouts. `C_T` is a program
  constant, so every payout from the same terms is visibly "the same payroll".

The value is a blind co-signer: it enforces a rule it can't read, so it has less to leak or censor on.
It is not payroll confidentiality toward the Ark server.

## 2. Statement

Outputs whose logical hash is `vh` are exactly `[(out_i, payee_i)]_{i<N}`, where:
- `rem_0 = V`;
- `out_i = min(cap_i, floor(rem_i · bps_i / 10⁴))` for `i < N−1`;
- `rem_{i+1} = rem_i − out_i`;
- `out_{N−1} = rem_{N−1}` (the residual);
- `(salt, payee_i, bps_i, cap_i)` opens `C_T`, a Poseidon chain.

With `bps = 10⁴` a tier is a pure cap tier; with `cap = ∞` it is pro-rata of the remainder. This covers
`split-payment` and the `paying-agent-waterfall` bindings (`ma-closing`, `liq-pref`; read DEMO.md).

| | |
|---|---|
| **Public** | `vh` (2 × 128-bit limbs, leaf 0); `C_T` (leaf 1, a program constant or RECUR state) |
| **Private** | salt, `payee_i` (SHA256(spk) limbs), `bps_i`, `cap_i`, V, quotient and remainder helpers |

**Design choice (measured, see §5).** `vh` is recomputed in-circuit from the private output list:
`SHA256(SHA256(be64 values) ‖ SHA256(spk hashes))` (read: `cashu_reserve.rs` view, `bitcoin/env.c:150-164`).
That costs about 6 SHA blocks. The alternative, 2N extra public leaves (amount and script per output),
costs about 15 Merkle nodes ≈ 885k for N = 4 (inferred). V needs no leaf: Σ out = V by construction,
and Ark off-chain spends carry no fee.

## 3. What must be written

| Part | What | Where |
|---|---|---|
| (a) circuit | `Payroll(N)` + `VhFromOutputs(N)` (done, skeleton) | `circuits/payroll.circom`, `circuits/vh.circom` |
| (b) Simplicity wrapper | simple-groth16 verifier in logical-payment binding mode; leaf 1 = `C_T` constant; nothing else native | `~/simple-groth16/groth/core/binding.py` (shared step 1); program in `shepherd-demos/demos/zk-payroll/simplicity/` |
| (c) client prover | terms file → payout → witness → snarkjs → envelope; the payroll operator runs it | shared `groth16-gate` prover tool (shepherd-bark or a SimplicityOS extension) + a terms→input adapter |
| (d) engine / co-signer | none beyond the shared ZK ceiling tier (55–60M mWU) | `simplicity-ark/src/lib.rs` (shared) |
| (e) wallet / app | payroll operator UI: hold terms + salt; payees receive normally | shepherd-bark CLI subcommand (inferred) |
| (f) out of scope | none. captaind unchanged |

## 4. Demo vectors (measured as witness accept/reject; `vectors/`)

N = 4, V = 200,000:
- P1: 50% capped at 60k;
- P2: 30% of the rest, capped at 25k;
- P3: 50% of the rest;
- P4: the residual.

Payout = [60,000, 25,000, 57,500, 57,500].

| Vector | Result |
|---|---|
| `accept` | witness OK |
| `reject_skim`: P2 +1 sat, P4 −1 sat | rejected |
| `reject_redirect`: P4 paid to a stranger's script | rejected |
| `reject_terms`: prover opens a raised P1 cap against the program's `C_T` | rejected |

## 5. Constraint counts (measured)

| Circuit | Constraints |
|---|---|
| `payroll_core_main` (N = 4; public `vh`, `C_T`) | **181,567** |
| `payroll_bound_main` (+ simple-groth16 SHA Merkle root of [vh, C_T]) | **241,613** |
| `commit_main` (the C_T Poseidon chain alone, helper) | 1,284 |

About 97% of the core is the in-circuit `vh` (6 SHA-256 blocks at about 29.5k each). The bound − core
difference of 60,046 gives one Merkle node; inferred. The rule itself is about 4–5k.

**Prove: not run.** The circuit is over 2^16, so it needs a 2^18 ptau. Inferred: about 3–6 s with
snarkjs on this Mac, scaled from project 11's measured prove.

```
cd ~/simplicityos-zk && nix develop -c projects/09-private-payroll-splits/build.sh
```

## 6. Dependencies

- Shared `groth16-gate` (roadmap steps 1–5): binding mode, Bitcoin pruner, prover tool, ZK ceiling tier.
- `VhFromOutputs` is the same gadget as in project 10, and any "outputs match X" circuit. It should
  move into a shared lib.

## 7. Effort, risks, verdict

- **Effort (inferred):** about 1 week after `groth16-gate`. That covers the circuit hardening,
  variable-count outputs (padding + selector + variable-length SHA), the demo, and e2e.
- **Risks / open questions:**
  - **Thin privacy for simple splits** (§1). Pitch it as a hidden waterfall or hidden roster, not
    "hidden splits".
  - **Variable N.** Payees with zero payout must be dropped from the outputs. That needs a
    variable-length SHA (zk-email style `Sha256General`), about +30% (inferred).
  - **Fresh payee scripts per payout**, for unlinkable payees: proving `spk = tweak(P_i, t)` needs
    non-native secp256k1 in-circuit, 100k+ (inferred). Alternative: payees pre-commit a Poseidon
    list of addresses.
  - `C_T` constant links all payouts. A RECUR state re-commit per period would unlink them, but the
    co-signer still sees the same coin chain.
  - **Cost.** `vh` recomputation dominates. An "input" convention (amounts as Groth16 public inputs)
    trades the 177k circuit SHA for about 6.4M mWU per input in the verifier.
- **Verdict: 🟡.** Technically straightforward and measured, but the privacy gain is real only for
  waterfalls with unhit tiers and for hidden roster roles.
