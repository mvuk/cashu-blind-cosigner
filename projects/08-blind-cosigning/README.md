# 08 blind co-signing (research)

_First look, 2026-11-05. **Measured** = run on this Mac. **Read** = read in code or docs.
**Inferred** = reasoned, not run. **Recalled** = from memory of a paper, to be checked before
it's cited._

## 1. Goal

The shepherd co-signer produces its share of a VTXO signature **without seeing the message**.
A proof shows that the hidden message is the BIP341 sighash of a transaction satisfying
policy P, and that the blinded challenge the co-signer signs was derived from it honestly.

**Hidden from the co-signer:**
- the transaction: amounts, outputs, which coin;
- the user's key;
- linkage between its sessions and the final signatures.

**Not hidden from captaind.** captaind is a MuSig2 party on every Ark spend, so it always sees
the full transaction. Blindness here protects only against the co-signer, or a FROST panel
member. The protocol is unchanged for captaind (see 3d).

**Still visible to the co-signer:**
- that a session happened;
- which policy (circuit and verifying key);
- its own nonce.

## 2. Statement (predicate blind Schnorr inside nested MuSig2)

Current flow (read: `shepherd-cosigner/README.md`, `cosigner/src/authorizer.rs:80-114`,
`ark_signer.rs`):
- the co-signer holds S, and the user-side key is `C = KeyAgg(U, S)` (nested MuSig2 with
  captaind);
- it builds the logical view, evaluates the program, and only then releases its nonce;
- at finish it takes the server's nonce and partial and checks them, so today it sees
  everything.

Blind variant (inferred). The co-signer's partial is `s_S = k1 + b·k2 + c·a_S·x_S`. The user
replaces S's nonce contribution with `R_S* = R_S + αG + β·A_S` (`A_S = a_S·X_S`) and sends
`c = e + β mod n`, where:
- `e = H_BIP340(R'x, Qx, m)`;
- `R'` is the final aggregate nonce;
- `m` is the TapSighash.

The user then unblinds with `s_S* = s_S + α`. Check: `s_S*·G = R_S* + e·A_S`.

Plain blind Schnorr is broken under concurrent sessions by the ROS attack (Benhamouda et al.,
2021: polynomial time once about 256 or more sessions are open), and MuSig2's nonce
coefficient `b = H_non(aggnonce, Q, m)` adds a second value S must take on trust. Hence the
proof.

**What the proof shows** (the Fuchsbauer–Wolf style: *Concurrently Secure Blind Schnorr
Signatures*, Eurocrypt 2024, ePrint 2022/1676). **Recalled:**
- the final signature is a plain BIP340 Schnorr signature;
- the user sends a NIZK that its challenge is well formed, plus an encryption of its witness
  under a CRS key for straight-line extraction;
- security holds in the ROM + AGM;
- the same paper defines *predicate* blind signatures, where the NIZK also proves P(m).

| | |
|---|---|
| Public | `c`, `R_S` (S's two session nonces), `b`, X_S, the policy id, (FW) the ciphertext |
| Private | `m`'s preimage: the tx fields and outputs (P is checked over them); α, β; U and the other nonces; `a_S` (KeyAgg over a hidden U) |
| Relations | `m = TapSighash(tx)`, `P(outputs)`, `b = H_non(…, m)`, `R' = R1 + b·R2 + αG + β·A_S`, `e = H_BIP340(R', Q, m)`, `c = e + β mod n`, `A_S = KeyAggCoef(U, S)·X_S`, (FW) the ciphertext encrypts (m, α, β) |

**`vh` is deliberately not public.** Hiding the payment from the co-signer is the point, so the
binding is to `c` and the session nonce. The template's "expose `vh`" rule is waived here.

## 3. What must be written

| | What | Where |
|---|---|---|
| (a) circuit | <ul><li>SHA half: done, `circuits/blind_challenge.circom` (TapSighash with `sha_outputs` computed in-circuit, P = "output 0 ≤ CAP", BIP340 challenge)</li><li>Still to write: secp256k1 point ops (circom-ecdsa), `b` and KeyAgg hashes, `mod n`, the FW encryption</li></ul> | this dir |
| (b) Simplicity | **Effectively none.** The co-signer has no view to evaluate. The only thing left to run is "verify this Groth16 proof with public `c`". That is better done by a native arkworks engine (FEASIBILITY 1.4 option D, 0.93 ms) than by the 68 ms Simplicity verifier. **This replaces Simplicity for this flow.** It doesn't extend it. | engine-api: a `blind-groth16` engine |
| (c) prover tool | Per signing session, and there are several per Ark payment (checkpoint and arkoor txs; in rounds, forfeits and tree sigs). rapidsnark is needed at about 2M constraints. | shepherd-bark |
| (d) co-signer | A new nested protocol `blind-nested/1`, with: <ul><li>no view;</li><li>no server-partial check against the message (the co-signer can't know it);</li><li>no tip-height locktime stamping (`view.rs:16-21`);</li><li>keys looked up by policy, not by coin.</li></ul> captaind still sees an ordinary user-side aggregate nonce and partial (inferred: no captaind change). | `shepherd/interfaces/ark-cosign`, `shepherd-cosigner` (and `shepherd-frost`: the blind FROST is its own research problem) |
| (e) wallet | blinding and unblinding, and keeping α, β per session | shepherd-bark |
| (f) CDK | n/a | none |

## 4. Demo vectors (if ever built)

| Case | Expect |
|---|---|
| honest tx with output 0 ≤ CAP; unblinded signature verifies under C and then Q | accept |
| output 0 > CAP | no witness |
| `c` not derived from the proven `m` (an attempt to sign a different tx) | proof fails |
| wrong `b` (ROS-style nonce coefficient) | proof fails |
| the same proof replayed in a second session (S's fresh `R_S` is public) | refuse |

## 5. Measured

| Part | Constraints | |
|---|---|---|
| SHA half: `sha_outputs` (2 outputs) + TapSighash (239 B) + BIP340 challenge (160 B) + P | **268,159** | measured, 46 s compile |
| one fixed-base secp256k1 mult | **95,444** | measured in project 06 (circom-ecdsa) |
| one variable-base secp256k1 mult | **1,399,441** | measured in project 06 (circom-ecdsa) |

**Full-proof estimate (inferred):**

| Component | Constraints |
|---|---|
| SHA half | 0.27M |
| αG and (β·a_S)·X_S, fixed base | 0.19M |
| b·R2, variable base | 1.40M |
| about 3 point additions | small |
| `b` and KeyAgg hashes (about 6 blocks) | 0.18M |
| `mod n` | small |
| FW encryption | unknown |
| **Total** | **about 2.0M, plus the FW encryption,** per signing session |

Ark spends need several sessions per payment.

```sh
cd ~/simplicityos-zk && nix develop -c bash projects/08-blind-cosigning/build.sh
```

## 6. Dependencies

- A native Groth16 engine (FEASIBILITY option D) rather than the Simplicity verifier.
- The secp256k1 circuit components (shared with 06).
- A new ark-cosign protocol version.
- A blind FROST variant for panels (open research).
- None of project 01's binding work applies, since there's no `vh`.

## 7. Effort, risks, verdict

- **Effort:** months, not weeks (inferred):
  - protocol design and security argument: 4–8 weeks, needing a cryptographer;
  - circuit: 3–4 weeks;
  - co-signer and client protocol: 2–3 weeks;
  - FROST: open.
- **Top risk:** subtle protocol security. That covers ROS / concurrent sessions, MuSig2's `b`,
  and the key-agg coefficient over a hidden U. One mistake lets a user get S's signature on a
  tx violating P.
- **Candid value check:** captaind sees every tx anyway. The co-signer could instead see the
  tx and enforce a *hidden* policy via the "why" proofs (projects 02–05). That keeps
  Simplicity, keeps the view, and costs about 10–60k constraints instead of about 2M.
- **Other open questions:**
  - Stateful policies (RECUR windows) need state commitments and nullifiers in-proof.
  - Policy changes need a new circuit and a new ceremony.
  - The pre-signed L1 recovery and forfeits must also be blind-signed.
  - Rate limits per coin are impossible unless the coin is named.
- **Verdict: 🔴** as an engineering project now. Worth a short write-up, and possibly a
  conversation with the FW authors, but not a build.
