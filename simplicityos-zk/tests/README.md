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
| `l2_unlinkable` | 2 | two sessions can't be matched to their signatures (check 4): the linker that matches unblinded sessions (control) matches none |
| `l2_bad_proof` | 2 | a blinded challenge for a policy-violating transaction is refused |
| `l1c_change_spend` | 1 | a real payment with change (2 outputs: pay ≤ cap to the allowed script, change back home): accepted on its own tx; redirected change, shifted amounts, swapped outputs, no change output refused |
| `l2n_change_sign` | 2 | nested blind co-signing of a 2-output payment (change back to the coin's P2TR(Q), pay + change = the coin's value): the signature verifies on the real tx |

Other areas add their own rows: `l2n_*` (nested MuSig2), `perf_*` / `native_engine_*` (performance),
`integration_*` (regtest Ark).

## Running

```sh
nix develop -c python3 tests/run.py                 # everything, then a summary table
nix develop -c python3 tests/run.py --fast          # skip the slow pruner tests and perf
nix develop -c python3 tests/run.py --group unit,security   # or --skip nested,perf
nix develop -c python3 tests/run.py --list          # every test and its group
nix develop -c python3 tests/run.py sec_ros_plain_blind_schnorr
nix develop -c tests/reproduce.sh                   # check the artifact manifest, then run everything
nix develop -c tests/reproduce.sh --scratch         # rebuild every level from source first (~30 min, takes .heavy.lock)
```

The summary table marks each test PASS, FAIL or FINDING. FINDING means the test passes *because* a documented
weakness behaves as described (see below); a fix flips it, and the test and `SCOPE.md` must then be updated.

`tests/SCOPE.md` maps every component and property of the system to the test that checks it.

## Unit vectors (witness only, no proving)

`u0_multiplier_vectors`, `u1_universal_policy_vectors`, `u2_blind_policy_vectors` run each circuit's witness
generator on positive and negative inputs, one or more per constraint group (`tests/zkt/vectors.py`). A
negative vector names the exact failing assert, by template and source line, and for a shared template such
as `Num2Bits` also the line that called it. The commitment and binding relations have no assert: there the
witness exists, but its root is not the one the co-signer's program accepts (pinned C, or the co-signer's
own `(c, R)` view), and the vector checks that. Level-2 inputs are built with the level-2 code and a seeded
RNG (`tests/zkt/l2model.py`), so they are reproducible. `u3_generator_patches` checks the simple-groth16 fork's
two patches in the generated programs.

| Circuit | Vectors | Time |
|---|---|---|
| multiplier (L0) | 3 | < 1 s |
| universal_policy (L1) | 11 | ~5 s |
| blind_policy (L2) | 17 | ~2 min (about 24 s per full witness, 3 in parallel) |
| change_policy (L1 change, `u1c_change_policy_vectors`) | 13 | ~6 s |
| nested_change (L2 nested change, `u2n_nested_change_vectors`) | 10 | ~2 min (about 35 s per witness, 2 in parallel) |

## Security tests (`tests/security/`)

Each attack is run against the level code, with a positive control, so a refusal means the mechanism worked.
They are demonstrations, not proofs.

| Test | Shows |
|---|---|
| `sec_ros_plain_blind_schnorr` | the ROS attack (Benhamouda–Lepoint–Loss–Orrù–Raykova 2021) on the pre-fix co-signer (kept in the test as `ConcurrentCoSigner`) when it signs any c: 256 concurrent sessions give 257 BIP340 signatures; the extra one pays the whole coin to the attacker (libsecp256k1 verifies it) |
| `sec_ros_free_c_no_witness` | a freely chosen c, or an honest c for a policy-violating m, has no witness in the level-2 circuit |
| `sec_ros_wellformed_queries` | the attack's queries are honestly blinded, so each one *is* well formed (all 256 pass the relation; a sampled one runs through the real circuit): against the concurrent co-signer (control) the forgery verifies; against the fixed `blind.CoSigner` the attack is refused at its 2nd nonce |
| `sec_ros_sequential_cosigner` | one open nonce per co-signer key on the real co-signers: flat and nested, in memory and in the on-disk store (two processes, two protocols, one key); a timeout burns an abandoned nonce |
| `sec_ros_commit_first_cosigner` | commit-before-nonce: the illustration (each session admits one challenge), and the real co-signers taking Com before the nonce and refusing any other Com |
| `sec_replay_l0_other_tx`, `sec_replay_l1_cross_app`, `sec_replay_l2_session_mix`, `sec_replay_l2_policy_swap` | replay and mix-and-match in the engine: other tx, other app, other session's (c, R), policy P1 on a P2 coin |
| `sec_prune_l0_wrong_tx_slow`, `sec_prune_l2_policy_swap_slow` | the same one step earlier: the pruner runs the full program and fails (~3 min each) |
| `sec_nonce_single_use`, `sec_nonce_reuse_extracts_key` | one signature per nonce, and why: two signatures with one r give x = (s1 − s2)/(c1 − c2), then any payment can be signed |
| `sec_nonce_state_persisted` | the nonce lives only in the co-signer's store (`level2-blind/build/cosigner_state/`): never in the user's files (scanned); a session opened in one process signs in another, once; a 2nd request from a third process is refused |
| `sec_unlinkable_with_control` | `blind.naive_link` links all unblinded sessions (control) and none of the 64 blinded pairings; every pairing is algebraically consistent in both (necessary, not sufficient) |

## Findings the suite documents

| Test | Finding |
|---|---|
| `u2_blind_policy_vectors` (`l2_other_coin_same_key`) | The flat level-2 circuit takes the input-side BIP341 digests as free private inputs. A proof checked under coin A's policy can therefore yield a signature for a transaction spending any other coin under the same key X (in the flat protocol all such coins share the script P2TR(X); what differs is the outpoint). Fixed in the nested change circuit, which computes `sha_scriptpubkeys` from the view's Qx and `sha_amounts` from the coin's value (`l2c_other_coin`, `l2c_two_inputs`, `l2c_coin_value_lie`); the outpoint stays free. |

Fixed (the tests now pass without a finding): `sec_ros_wellformed_queries` (one open nonce per co-signer key, plus
commit-before-nonce in the nested co-signer), `sec_nonce_state_not_persisted` → `sec_nonce_state_persisted` (the
co-signer's own nonce store), `sec_unlinkable_with_control` (`blind.linkable()` replaced by `naive_link` with a
control, and `pairing_consistent`). See `level2-blind/README.md` "Not yet".

## Reproducibility (`tests/reproduce.sh`, `tests/expected.json`)

`tests/expected.json` pins SHA-256 hashes, CMRs and public signals in three sections:

- **deterministic**: r1cs and wasm, circuit sources, the PSE ptau files (SHA-256 and the S3 multipart ETag,
  which matches the live S3 header), inputs and transactions, policy commitments, level-0/1 public signals,
  and seeded level-2 instances. These change only when a source changes.
- **cached**: the dev builds in `*/build/` that the tests use. Their phase 2 used `snarkjs zkey contribute -e=…`,
  and snarkjs mixes 64 bytes of OS randomness into that entropy, so these VKs, and the programs, CMRs and
  pruned bytes derived from them, can't be rebuilt bit for bit. They are pinned so drift is caught.
- **scratch**: `reproduce.sh --scratch` rebuilds every level into `tests/build/scratch/` with a fixed-beacon phase 2
  (`zkey beacon`) on the pinned PSE ptau. It proves, generates and prunes the verifier, runs it in the engine
  and, at level 2, blind-signs and checks with libsecp256k1. Groth16 proofs are randomized by design, so proofs
  and pruned witness bytes aren't pinned; VKs, programs, CMRs, pruned program bytes and public signals are.

`repro_manifest` compares all three sections. After a deliberate change, re-record with
`nix develop -c tests/reproduce.sh --record [deterministic|cached|scratch]`.

## Layout

| Path | Contents |
|---|---|
| `run.py` | the runner, the level 0–2 worked examples, and the summary table; picks up `zkt/units.py`, `zkt/manifest.py`, `security/*.py` and any `suite_*.py` |
| `zkt/` | helpers: `common.py` (paths, engine, root, seeded RNG), `witness.py` (witness runner, assert locator), `vectors.py`, `l2model.py`, `units.py`, `manifest.py`, `scratch.py` |
| `security/` | `ros.py`, `replay.py`, `nonce.py`, `unlink.py` |
| `suite_change.py`, `zkt/change_vectors.py` | the change circuits: vectors (`u1c_*`, `u2n_*`), end to end (`l1c_change_spend`, `l2n_change_sign`) |
| `SCOPE.md` | scope map: components and properties → tests |
| `expected.json` | the artifact manifest |
| `reproduce.sh` | cached or from-scratch reproduction |
| `out/` | transcripts, one JSON per test |
