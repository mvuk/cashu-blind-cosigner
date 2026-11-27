# 06 unlinkable ecash exit (Cashu mint)

_First look, 2026-11-05. **Measured** = run on this Mac. **Read** = read in code or docs.
**Inferred** = reasoned, not run._

## 1. Goal

A Cashu token holder redeems their token against the mint's reserve coin
(`~/cashu-simplicityos`, RECUR program `cashu-reserve`), through the co-signer, by
**nullifier**, without revealing which issued token it is.

**Hidden from the mint and the co-signer:** the issuance-time link. That is which blind
signature (`B'`, `C'`) the token came from, and so which mint or swap session (and payer)
bought it.

**Still visible:**
- the amount and keyset;
- the payee script (use a fresh key);
- the nullifier, so the same token can't exit twice;
- that an exit happened.

**Why this needs ZK at all (read: NUT-00, NUT-12).** The mint sees `B' = Y + r·G` at
issuance and `Y = hash_to_curve(x)` only at redemption, so plain Cashu redemption is already
unlinkable. The problem is that the co-signer doesn't hold the mint key `a`, so it can't check
`C = a·Y` directly. The only public check is the NUT-12 DLEQ, and that check is over
`(B', C')`: verifying it needs `r`, which hands the mint the issuance link.

## 2. Three designs

| | How the exit is checked | Unlinkable? | Circuit | Scope |
|---|---|---|---|---|
| **(iii) native** | The holder reveals `x, C, r, e, s`. The program recomputes `Y`, `B' = Y + rG`, `C' = C + rA` and checks the NUT-12 DLEQ with secp jets (`scalar_*`/`fe_*`/`gej_*`, SHA-256). Nullifier `Y` is recorded in RECUR state. | **No.** `r` and `B'` link the token to its issuance session. | none | client only (works with any NUT-12 mint) |
| **(i) DLEQ in BN254** | The same relation, proven in zero knowledge. Public: `Y` (the nullifier), `A` (the keyset key, which fixes the amount), `vh`. | **Yes** | about 3.8M constraints (below) | client only |
| **(ii) Poseidon note tree** | At issuance the wallet sends `cm = Poseidon(x, amount, ρ)` with each `B'`. The mint appends `cm` to a Poseidon tree whose root it signs in its epoch manifest. Exit = tree membership, plus nullifier `Poseidon(x, 1)`, plus non-membership in the mint's signed spent set. | **Yes** (as long as the mint can't tie `cm` to `B'`: one `cm` per output, batched) | **162,152 (measured)** | **needs CDK/mint changes and a NUT.** Outside client-only scope. Flagged. |

**A fourth option, noted not chosen.** The co-signer holds a copy of the mint key `a`, checks
`C = a·Y` natively, and nothing links. But the co-signer could then print tokens and drain the
reserve. A threshold share of `a` is the CDK work FEASIBILITY 2.1 already marks out of scope.

### Design (i) statement

- **Statement:** I know `x, C, r, e, s` with:
  - `Y = hash_to_curve(x)` (NUT-00, SHA-256 try-and-increment);
  - `B' = Y + rG` and `C' = C + rA`;
  - `R1 = sG − eA` and `R2 = sB' − eC'`;
  - `e = SHA256(hex(R1) ‖ hex(R2) ‖ hex(A) ‖ hex(C'))` (NUT-12: 4 × 130 hex chars).
- **Public:** one signal, `root(vh, SHA(Y ‖ A ‖ amount))`.
- **Private:** `x, C, r, e, s` and the points along the way.

### Design (ii) statement (skeleton built)

- **Statement:** `circuits/note_exit.circom` (header comment).
- **Public:** one signal, `root = SHA(vh ‖ SHA(nf ‖ issuedRoot ‖ spentRoot ‖ amount))`. The
  program recomputes it from values it holds or checks: the BIP340-signed epoch roots
  (FEASIBILITY 2.2 design 0), the payout amount, and `nf`.
- **Private:** `x, ρ`, the issued path, and the spent low-leaf and its path.
- **Parameters:** depth 20.

## 3. What must be written

| | (i) DLEQ in BN254 | (ii) note tree |
|---|---|---|
| (a) circuit | `hash_to_curve` (2 SHA calls + decompression), 4 fixed-base and 2 variable-base secp256k1 multiplications (circom-ecdsa templates), 9-block SHA over hex, and the binding | `circuits/note_exit.circom` (skeleton done) |
| (b) Simplicity | a new `exit` path in `cashu_reserve.rs` (`overlay/shepherd-demos/simplicity-runner/src/demos/`), with: <ul><li>a liveness gate (the mint's last signed manifest older than T, by clock key K), so the exit opens only when the mint is gone. Otherwise a token can be both swapped at the mint and exited;</li><li>a nullifier set in RECUR state (an SHA-256 sparse-Merkle root; the program checks the non-membership and insertion natively, at O(log N) SHA jets);</li><li>`amount(A)` constant per keyset;</li><li>the generated verifier with `vh` binding.</li></ul> | the same, plus checking the signed `issuedRoot` and `spentRoot` |
| (c) prover tool | rapidsnark required (snarkjs at about 4M constraints is minutes and tens of GB; circom-ecdsa's README says `verify` (1.5M) needs 56 GB of RAM for setup) | snarkjs is fine (about 160k) |
| (d) engine / co-signer | ZK ceiling tier (shared). The RECUR state grows by one root. | the same |
| (e) wallet | ark-cashu (`~/cashu-simplicityos/ark-cashu`): keep `r` and the DLEQ for each proof (NUT-12 already does); add an "exit" command | ark-cashu: generate `cm` and keep `ρ` and the paths |
| (f) CDK | none | **yes**: accept `cm`, maintain and sign the Poseidon trees (issued and spent). Outside client-only. |

## 4. Demo vectors (for whichever design is built)

| id | Case | Expect |
|---|---|---|
| EX-001 | mint silent for more than T; a valid token exits to a fresh key for its amount | accept |
| EX-002 | the same token (same nullifier) exits a second time | refuse (nullifier in state) |
| EX-003 | exit while the mint is live (last manifest is fresh) | refuse (liveness gate) |
| EX-004 | proof for `vh` paying R, output changed to EVIL | refuse (root mismatch) |
| EX-005 | (ii) a `cm` not in the signed `issuedRoot` / (i) a forged `C` with no valid DLEQ | refuse; no witness can be built |

## 5. Measured

| Circuit | Constraints | Compile |
|---|---|---|
| `note_exit` (ii), D = 20: 2 Poseidon paths, 3 Poseidon calls, 2 × `LessThan(250)`, SHA-1024 + 1 SHA node | **162,152** | 31 s |
| one fixed-base secp256k1 mult (circom-ecdsa `ECDSAPrivToPub(64,4)`) | **95,444** (matches the README's 95,444) | 54 s |
| one variable-base secp256k1 mult (circom-ecdsa `Secp256k1ScalarMult(64,4)`) | **1,399,441** (measured; consistent with the README's 1,508,136 for full ECDSA verify) | 98 s |

**Design (i) estimate (inferred from the rows above and circomlib SHA, about 29.6k per 64-byte
block):**

| Component | Constraints |
|---|---|
| 4 fixed-base mults (rG, rA, sG, eA) | about 0.38M |
| 2 variable-base mults (sB', eC') | 2.80M (2 × 1,399,441, measured per mult) |
| `hash_e`: 520 bytes, 9 blocks, plus hex encoding | about 0.28M |
| `hash_to_curve`: about 3 blocks, plus `y² = x³ + 7` | about 0.1M |
| point additions and the binding (SHA leaf + node) | about 0.2M |
| **Total** | **about 3.8M** |

No proving was done.

```sh
cd ~/simplicityos-zk && nix develop -c bash projects/06-unlinkable-ecash-exit/build.sh --ec
```

`third_party/circom-ecdsa` is a shallow clone of 0xPARC/circom-ecdsa. Its `node_modules` is a
symlink to the toolchain.

## 6. Dependencies

- Project 01's shared path: binding mode, ZK tier, prover tool, pruner.
- FEASIBILITY 2.2 design 0 (the mint's signed epoch manifest, checked natively). This gates
  (ii), and gives (i) its liveness signal.
- The RECUR nullifier-set pattern. It's reusable for project 05-style rate limits.

## 7. Effort, risks, verdict

- **Effort:**
  - (iii) native: about 1 week;
  - (i): 3–4 weeks, mostly the in-circuit `hash_to_curve`, hex `hash_e` and rapidsnark
    plumbing;
  - (ii): 1–2 weeks client-side plus CDK work and a NUT (not ours to ship).
- **Top risk: the L1 exit (FEASIBILITY 1.9).** The reserve's `recover` path is a pre-signed
  claim to the operator's committed L1 address. It can't check a proof or a nullifier. If
  the Ark server or the co-signer is gone, holders' exits don't exist and the reserve goes
  to the operator. So this exit protects holders only against a **dead or rogue mint with a
  live co-signer and Ark server**.
- **Open questions:**
  - Mint-alive double spend (needs the liveness gate, or the mint honouring the reserve's
    nullifiers, which is CDK).
  - Tokens spent at the mint after its last manifest.
  - Payout ordering if holders' claims exceed the reserve.
  - (i) costs a heavy client prover per token, one proof per token. Batching many tokens into
    one proof multiplies the circuit.
- **Verdict: 🟡.**
  - (iii) is cheap and real, but linkable.
  - (i) is unlinkable and client-only, but about 4M constraints.
  - (ii) is cheap but needs the mint's cooperation.
  - All three are capped by the L1-exit limitation.
