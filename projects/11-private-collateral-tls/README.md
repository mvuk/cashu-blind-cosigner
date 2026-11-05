# 11 · Private collateral via TLS / DKIM

_First look, 2026-11-05. **Measured** = run on this Mac (M5). **Read** = read in code or docs. **Inferred** = reasoned, not tested._

## 1. Goal, what is hidden

**Goal.** A borrower proves "my balance at an outside institution is ≥ N" from an authenticated source.
That unlocks a loan or credit-line drawdown from a lender's program coin, as in a `btc-term-loan`
variant.

**Hidden from the co-signer and the Ark server:**
- the balance itself;
- the account number;
- the rest of the HTTPS response or email.

**Visible:**
- the drawdown amount and outputs (always);
- N;
- the epoch;
- a nullifier (one draw per account per epoch at this co-signer);
- the attestation commitment `H`;
- **the institution**, which is the trust root for the source (see §7);
- the notary key.

## 2. Options surveyed, and the trust root

| Source | What signs | Trust root | In-circuit cost | Status |
|---|---|---|---|---|
| **zk-email (DKIM)**: a bank statement or alert email | the bank's mail domain, RSA-2048 | DNS DKIM key for the domain (pin the key hash in the program; rotation breaks it); the bank must put the balance in a signed email | RSA-2048: **185,903** (measured, zk-email `RSAVerifier65537(121,17)`). Header SHA ≤ 1024 B: **505,389** (measured, `Sha256Bytes(1024)`). Body hash + regex + base64: inferred +0.3–2M | stock circuits; header-only is about 0.7M+ |
| **TLSNotary** (MPC-TLS + notary) | a notary signs an attestation over hash commitments to transcript ranges | the notary (an MPC participant, so it can't forge alone, but it can collude with the prover) **and** the server's TLS cert, which the verifier checks on the revealed server identity | **only the commitment opening + parse**, if the program verifies the notary signature natively (below): **60,112** for the skeleton | the attestation is ECDSA (secp256k1 or P-256; inferred from TLSNotary docs, not checked here) |
| zkTLS proxy / attestor (Reclaim, zkPass, Opacity…) | an attestor that observed the TLS session signs the claim (ECDSA secp256k1, typical) | the attestor set (often a single operator), plus the TLS cert | same as TLSNotary if the claim commits by hash | inferred |
| Full in-circuit TLS (verify cert chain + handshake + AES-GCM) | the server itself | the Web PKI root | several million constraints or more (inferred) | research |

**Key design point (inferred).** Verify the notary/attestor signature **natively in the Simplicity
program**, not in the circuit.
- A secp256k1 ECDSA verify can be written with existing secp256k1 jets (scalar inverse plus a linear
  combination). With a BIP340 notary key it is just `bip_0340_verify`.
- The circuit then only proves that `H` opens to a range containing balance ≥ N. The co-signer learns
  `H`, which is a hiding hash with a blinder.
- **P-256 has no jets.** A P-256 notary would push the signature into the circuit: about 1.5–2M
  non-native constraints (inferred).

**Recommendation:** TLSNotary (or an attestor) with a secp256k1 notary key, verified natively.
DKIM only where a bank sends signed balance emails.

## 3. Statement (skeleton: the TLSNotary commitment path)

**Attestation.** The attestation commits to a byte range `R` of the response:
`H = SHA256(R ‖ blinder₁₆)`. The skeleton uses a fixed 44-byte template:
`{"acct":"DDDDDDDD","balance":"DDDDDDDDDDDD"}`, with the balance in cents.

**The borrower proves:**
- `R` opens `H`;
- `R` matches the template;
- the balance is ≥ N;
- `nullifier = Poseidon(acct, epoch)`.

| | |
|---|---|
| **Public** | `vh` (leaf 0, binding only), `H` (two limbs, leaf 1), `nullifier` (leaf 2), `N·2³² + epoch` (leaf 3) |
| **Private** | `R` (44 bytes), blinder |

**The loan program (native):**
- notary signature over the attestation containing `H`;
- drawdown ≤ LTV(N);
- the epoch is fresh against the co-signer clock;
- repayment and liquidation paths as in `btc-term-loan`.

## 4. What must be written

| Part | What | Where |
|---|---|---|
| (a) circuit | `Collateral()` (done, skeleton); a real version needs a variable-offset JSON/HTTP parser (zk-regex style) and the TLSNotary commitment encoding | `circuits/collateral.circom` |
| (b) Simplicity | verifier + **native notary-signature check over TLSNotary's attestation encoding** (Merkle of fields, BCS / hash; unread here) + loan rules | new `shepherd-demos/demos/zk-collateral-loan/`; based on `demos/btc-term-loan` |
| (c) client prover | run TLSNotary prover against the bank, extract the range + blinder, build the witness, prove (about 1–2 s) | shared prover tool + a TLSNotary-to-witness adapter (Rust, `tlsn` crates) |
| (d) engine / co-signer | shared ZK ceiling tier; a nullifier store (shared with project 12); possibly an ECDSA-secp256k1 Simplicity fragment (no new jet) | `simplicity-ark`, `shepherd-cosigner` |
| (e) wallet / app | borrower flow: notarise → prove → draw; a lender/notary registry | shepherd-bark |
| (f) out of scope | running a notary (a third-party service); a bank-side lien or account freeze. Captaind unchanged |

## 5. Demo vectors (measured as witness accept/reject; `vectors/`)

The range is `{"acct":"00451207","balance":"000012500000"}`, i.e. 125,000.00. N = 100,000.00.

| Vector | Result |
|---|---|
| `accept` | witness OK |
| `reject_below`: balance 99,999.99 | rejected |
| `reject_forged`: plaintext edited to 990,000.00, notarised `H` kept | rejected |
| `reject_nullifier`: a fresh nullifier to dodge the per-epoch limit | rejected |

## 6. Constraint counts (measured)

| Circuit | Constraints |
|---|---|
| `collateral_core_main` (8 public signals) | **60,112** (2 SHA blocks, about 59k, plus about 1k parse, compare and nullifier) |
| `collateral_bound_main` (+ SHA Merkle of 4 leaves) | **239,587** |
| zk-email RSA-2048 alone (third-party) | **185,903** |
| zk-email `Sha256Bytes(1024)` (third-party) | **505,389** |

**Prove (measured):** core, 2^16 local ptau (one throwaway contribution), snarkjs groth16 prove **1.58 s** wall; verify OK.

```
cd ~/simplicityos-zk && nix develop -c projects/11-private-collateral-tls/build.sh [prove|measure]
# measure: shallow-clones zkemail/zk-email-verify (066c874) into third_party/ and counts RSA + SHA
```

## 7. Dependencies

- Shared `groth16-gate` (steps 1–5).
- The nullifier store, shared with 12.
- The `btc-term-loan` program.
- TLSNotary (external).

## 8. Effort, risks, verdict

- **Effort (inferred).** The skeleton-level demo, with a stand-in notary signing `H` via BIP340, takes
  about 1.5 weeks after `groth16-gate`. Real TLSNotary integration (attestation encoding, a parser for
  a real bank API, ECDSA-in-Simplicity) takes +3–4 weeks. The DKIM path is 1–2 weeks of circuit work,
  but it means a 1–3M-constraint prover (30–60 s with snarkjs, FEASIBILITY §1.6) and a 2^21–2^22
  ceremony.
- **Risks / open questions:**
  - **There is no lien.** The proof shows the balance at time t. The borrower can move the money
    right after, and the same balance can back loans at other lenders or co-signers (the nullifier is
    per co-signer). This is the decisive economic risk: it is a credit signal, not collateral.
  - **The notary trust root.** A colluding notary and borrower can forge.
  - **Account ownership.** The proof shows a logged-in session saw the balance, not that the borrower
    owns the account.
  - **The institution is revealed** (server identity) unless the cert chain is proven in-circuit,
    which costs millions.
  - **Format brittleness:** banks change their JSON or HTML.
  - **The attestation encoding and the signature algorithm** of the current TLSNotary release were
    not checked in this pass.
- **Verdict: 🔴 as collateral, 🟡 as a credit-line signal.** The circuit is cheap (60k) with the
  native-signature trick, but the trust root and the missing lien limit what a lender can rely on.
