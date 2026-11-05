# Test suite: a program co-signs, with a proof, and the co-signer is blind

Every test is a worked example. It runs a spend through the co-signer and writes a
**transcript** to `tests/out/<test>.json`:

| Field | What it holds |
|---|---|
| `cosigner_view` | every byte the co-signer received: the request, the program, the witness, and the transaction or the blinded challenge |
| `proof` | the Groth16 proof and its public signal |
| `verdict` | the engine's accept or refuse, its reason, and the cost |
| `signature` | the final BIP340 signature, verified against the coin's key |
| `secrets` | what the app knows and the co-signer must not: the app or policy, its parameters, and (at level 2) the transaction |
| `blindness` | the result of the blindness checks below |

## Blindness checks

A test proves blindness by checking concrete facts about `cosigner_view`. It doesn't
just claim it.

1. **No secret appears.** Each secret is searched for in the view's bytes in every
   encoding it could take: raw, hex, 8/32-byte big- and little-endian integers, and its
   SHA-256. Any hit fails the test.
2. **Two apps look alike** (level 1). Two different apps (e.g. a Cashu melt and a payroll
   split) are run, and their views must have the same program structure (identical up to
   the salted commitment constant), the same witness size, and the same request fields.
3. **The transaction never reaches the co-signer** (level 2). The view contains no
   sighash, txid, output script or amount of the final transaction. Yet the final
   signature verifies on that transaction.
4. **Unlinkable sessions** (level 2). Two co-signing sessions are run, and the views are
   shuffled against the two final signatures. The co-signer's view gives no way to match
   them: blinding factors make every pairing equally consistent, and the test checks
   that algebraically.

These checks are evidence, not a security proof. The cryptographic argument for level 2
goes to a cryptographer (projects/15-blind-cosigner/DESIGN.md §6).

## Tests by level

| Test | Level | Shows |
|---|---|---|
| `l0_gate_accept` | 0 | a valid proof bound to the payment is accepted by the shepherd engine, and the co-signer signs |
| `l0_gate_redirect` | 0 | the same proof on a transaction paying elsewhere is refused (binding) |
| `l0_gate_tampered` | 0 | a flipped proof bit is refused |
| `l0_gate_ceiling` | 0 | refused at the default 40M ceiling, accepted at the ZK tier |
| `l1_two_apps_look_alike` | 1 | Cashu melt vs payroll split: identical co-signer views up to the salt (check 2) |
| `l1_policy_secret` | 1 | caps, allow-list and keys never appear in the view (check 1) |
| `l1_policy_violation` | 1 | a spend outside the hidden policy can't produce a proof, so it can't get a signature |
| `l2_blind_sign` | 2 | the co-signer signs a blinded challenge, and the unblinded signature verifies on the real transaction (check 3) |
| `l2_unlinkable` | 2 | two sessions can't be matched to their signatures (check 4) |
| `l2_bad_proof` | 2 | a blinded challenge for a policy-violating transaction is refused |

Run all of them with `nix develop -c tests/run.sh`.
