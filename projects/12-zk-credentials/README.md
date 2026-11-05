# 12 · ZK credentials

_First look, 2026-11-05. **Measured** = run on this Mac (M5). **Read** = read in code or docs. **Inferred** = reasoned, not tested._

## 1. Goal, what is hidden

**Goal.** Before the co-signer allows a spend (preauth-hold capture, subscription-pull, a gated
receive), the holder proves they hold a credential from issuer I that satisfies a predicate:
- age ≥ X;
- jurisdiction in an allow-list;
- accredited.

**Hidden from the co-signer and the Ark server:**
- the holder's identity and credential id;
- the exact birth date and jurisdiction;
- which credential was used;
- linkage between spends, beyond the nullifier's scope.

**Visible:**
- the spend's amounts and outputs (always);
- the issuer, via an epoch tag;
- the policy (min age, allow-mask, accredited flag);
- the date, the epoch, and the nullifier.

The nullifier is per credential per epoch, so it links spends by the same credential within one epoch
(inferred). With `scope = 0` it is one-use forever.

## 2. Statement

**Inputs from the issuer.**
- **The credential.** The issuer signs `M = Poseidon(credId, Poseidon(holderSecret), birthDay, juris,
  accredited, expiryDay)` with EdDSA-Poseidon over BabyJubJub.
- **The epoch record.** Per epoch, the issuer publishes `tagE = Poseidon(Ax, Ay, revRoot, epoch)` with
  a BIP340 signature. The program checks that signature natively, and `tagE` becomes a public leaf.
  This folds the issuer key, the revocation root and the epoch into one leaf. The program never needs
  Poseidon.

**The holder proves:**
- the EdDSA signature is valid under `(Ax, Ay)` behind `tagE`;
- `credId` is not in the revocation sparse Merkle tree `revRoot` (circomlib `SMTVerifier`, exclusion,
  depth 20);
- `today < expiryDay`;
- `today − birthDay ≥ minAgeDays`;
- the `juris` bit is set in `allowMask`;
- `needAcc ⇒ accredited`;
- `nullifier = Poseidon(holderSecret, scope)`.

| | |
|---|---|
| **Public** | `vh` (leaf 0), `tagE`, `nullifier`, and a policy word packing today, epoch, minAgeDays, needAcc, scope and allowMask (200 bits, one leaf) |
| **Private** | issuer key `(Ax, Ay)` (fixed by `tagE`), signature, `credId`, `holderSecret`, attributes, `revRoot`, SMT siblings and the old leaf |

`vh` is pure binding here: the proof can't be replayed onto another payment. The spend's amount rules
stay native Simplicity.

## 3. What must be written

| Part | What | Where |
|---|---|---|
| (a) circuit | `Credential(LEVELS)` (done, skeleton) | `circuits/credential.circom` |
| (b) Simplicity | verifier in logical-payment binding mode; native BIP340 check of the issuer's `tagE` record; leaf 3 = the policy constant (plus today from the co-signer clock); combined with the host app's amount rules | new `shepherd-demos/demos/zk-credential-gate/`; then into `preauth-hold`, `subscription-pull` |
| (c) client prover | holder wallet: store the credential, fetch the epoch record + SMT proof, prove (about 1 s) | shared prover tool + a credential store in shepherd-bark |
| (d) engine / co-signer | **a nullifier store.** The program can't hold a set. Options: (i) co-signer DB keyed (CMR, nullifier), refusing a repeat; (ii) a RECUR "registry" coin with an append-only SHA accumulator plus a non-membership proof (heavy). The FROST panel must agree on the set. Plus the shared ZK ceiling tier | `shepherd-cosigner/cosigner` (new), `simplicity-ark` |
| (e) wallet / app | issuer tool: keygen, sign credentials, maintain the revocation SMT, publish signed epoch records | small issuer CLI (new); circomlibjs is enough |
| (f) out of scope | none for Ark. The issuer's real-world KYC process is outside |

## 4. Demo vectors (measured as witness accept/reject; `vectors/gen.mjs`, circomlibjs 0.1.7)

Setup:
- the issuer key comes from a fixed seed;
- the revocation SMT holds 3 revoked ids;
- policy: age ≥ 18 y (6,575 d), allow-mask {2, 7}, accredited required.

| Vector | Result |
|---|---|
| `accept`: age 30, juris 7, accredited | witness OK |
| `reject_minor`: age 16 | rejected |
| `reject_jurisdiction`: juris 5 | rejected |
| `reject_revoked`: credId 222 is in the SMT | rejected |
| `reject_reused_nullifier_swap`: prover substitutes a fresh nullifier | rejected |

**Not exercised:** a *reused* nullifier. Rejecting one is the co-signer store's job (§3d), not the
circuit's.

## 5. Constraint counts (measured)

| Circuit | Constraints |
|---|---|
| `credential_core_main` (SMT depth 20; 10 public signals) | **12,011** |
| `credential_bound_main` (+ SHA Merkle root of 4 leaves: 3 nodes) | **191,747** |

**Prove (measured):** core, 2^16 ptau reused from project 11, snarkjs groth16 prove **0.91 s** wall; verify OK.

```
cd ~/simplicityos-zk && nix develop -c projects/12-zk-credentials/build.sh [prove]
```

**Binding cost dominates.** The 3 SHA nodes cost about 180k against a 12k statement. Two cheaper
options (inferred):
- **The "input" convention.** 10 public signals in the verifier cost about 6.4M mWU each, so 64M mWU
  over the base. Too much.
- **Shrink the tree to 2 leaves:** [vh, Poseidon-free packed word]. Here `tagE` is replaced by having
  the issuer sign a SHA-based record that also commits to the policy. That needs 1 node, about 72k.

## 6. Dependencies

- Shared `groth16-gate` (steps 1–5).
- The nullifier store is shared with FEASIBILITY §1.8 E ("per-user rate limit", "one-use vouchers").
  Build it once.
- The anonymous k-of-n circuit (roadmap step 6) uses the same EdDSA-Poseidon and Poseidon-path
  gadgets.

## 7. Effort, risks, verdict

- **Effort (inferred):** about 1–1.5 weeks after `groth16-gate`.
  - circuit hardening: 2 d;
  - issuer CLI and epoch records: 2 d;
  - co-signer nullifier store, with FROST consistency: 3 d;
  - demo: 2 d.
- **Risks / open questions:**
  - **Nullifier-set consistency across a FROST panel.** Every member must refuse a reuse. That needs
    a shared log, or the nullifier written into a co-signed state.
  - **Revocation freshness:** the program must reject a stale `tagE`, by epoch vs. co-signer clock.
  - **The issuer is trusted.** The issuer can also link credIds to people. Holder secrecy holds only
    toward the co-signer and Ark.
  - **BabyJubJub/BN254 is not post-quantum.**
  - **A per-issuer allow-list** of `tagE` signing keys lives in the program; key rotation means a
    new program or RECUR state.
- **Verdict: 🟢.** It is small (12k core), every gadget is stock circomlib, the vectors pass, and it
  fits Ark well: it gates co-signed spends without revealing the holder.
