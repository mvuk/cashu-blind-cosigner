# Scope map: what the system claims, and which test checks it

Every component and property of Bark + SimplicityOS + ZK (levels 0–2), each mapped to the test that
checks it. Test names are `tests/run.py` names (`nix develop -c python3 tests/run.py --list`); vector
names are rows inside the unit tests' transcripts (`tests/out/u*_vectors.json`).

Legend: **✓** checked · **F** checked, and the test documents a weakness (a *finding*; it passes while
the weakness is as described, so a fix flips it) · **pending: <area>** belongs to another work area ·
**gap** not tested yet.

## 1. Circuits, by constraint group

### Level 0: `stage0-gate/circuit/multiplier.circom`

| Group | Property | Test / vector |
|---|---|---|
| statement | `a·b = c` | ✓ `u0_multiplier_vectors`: `l0_ok`, `l0_wrong_product` (fails at `a * b === c`) |
| binding | the root holds outputs_hash of the bound tx | ✓ `l0_other_tx` (root mismatch), `l0_gate_redirect`, `sec_replay_l0_other_tx` |

### Level 1: `level1-universal/circuit/universal_policy.circom`

| Group | Property | Test / vector |
|---|---|---|
| outputs_hash | `vh = SHA(SHA(u64be value) ‖ SHA(SHA(spk)))` | ✓ `l1_wrong_outputs_hash` (fails at `vhLo.out === sighash[1]`), `l1_spk_byte_overflow` (Num2Bits from `b.in <== in`) |
| policy.cap | `value ≤ cap`, both 64-bit | ✓ `l1_value_over_cap` (`le.out === 1`), `l1_cap_overflow` (Num2Bits from `cb.in <== cap`), `l1_value_overflow`, `l1_policy_violation` |
| policy.destination | `SHA(spk) = allow` | ✓ `l1_wrong_destination` (`aHi.out === allowHi`) |
| commitment | `C = Poseidon(cap, allowHi, allowLo, salt)` | ✓ `l1_own_allow_list`, `l1_wrong_salt`, `l1_wrong_C` (all: root ≠ the pinned-C root) |
| root | `root = SHA(vh ‖ C)` with the top 3 bits cleared | ✓ `l1_ok_cashu_melt`, `l1_ok_payroll` (the root equals the Python model) |

### Level 2: `level2-blind/circuit/blind_policy.circom`

| Group | Property | Test / vector |
|---|---|---|
| sighash | `m` = BIP341 key-path sighash of the hidden 1-in/1-out tx | ✓ `l2_wrong_m_value`, `l2_wrong_m_locktime`, `l2_wrong_m_prevout` (all fail at `md.mod[i] === c[i]`) |
| policy.cap | `value ≤ cap`, 64-bit range checks | ✓ `l2_value_over_cap` (`le.out === 1`), `l2_value_overflow` (Num2Bits from `vb.in <== value`), `l2_cap_overflow` (from `cb.in <== cap`) |
| policy.destination | the paid key is the committed key | ✓ `l2_wrong_destination` (root mismatch: `C' ≠ C`) |
| commitment | `C = Poseidon(cap, keyHi, keyLo, salt)` | ✓ `l2_wrong_salt`, `l2_wrong_C` |
| nonce | `R' = R + αG + βX`, `R'.y` even | ✓ `l2_wrong_R` (c line), `l2_odd_R` (`ry.out[0] === 0`) |
| challenge | `c = H_BIP340(R'x, Xx, m) + β mod n` | ✓ `l2_wrong_beta`, `l2_attacker_chosen_c` (`md.mod[i] === c[i]`), `sec_ros_free_c_no_witness` |
| binding | `leaf0 = outputs_hash(OP_RETURN <c><Rx><Ry>)` | ✓ `l2_c_not_in_view` (root mismatch), `sec_replay_l2_session_mix` |
| root | `root = SHA(leaf0 ‖ C)` | ✓ `l2_ok_payroll`, `l2_ok_cashu_melt` |
| input binding | the hidden tx spends *this* coin | **F** `l2_other_coin_same_key`: the input digests (`shaPrevouts`, `shaAmounts`, `shaSpks`, `shaSeqs`) are free private inputs, so a proof under coin A's policy gets a signature for a tx spending any coin under the same key X |
| tx shape | more inputs/outputs, Ark checkpoints | gap (the circuit only covers 1 input and 1 output; level2-blind/README "Not yet") |

## 2. Generator patches (`vendor/simple-groth16`, PROVENANCE.txt)

| Property | Test |
|---|---|
| `GROTH_BINDING_JET=outputs_hash`: every program binds with `jet_outputs_hash`, never `sig_all_hash` | ✓ `u3_generator_patches` |
| `GROTH_PIN_SIBLINGS=C`: C is a program constant; two apps' verifiers differ in exactly that line | ✓ `u3_generator_patches`, `l1_two_apps_look_alike` |
| the pinned check fires inside the program (a P1 proof on the P2-pinned verifier) | ✓ `sec_prune_l2_policy_swap_slow` |
| the generated program is reproducible from a VK | ✓ `repro_manifest` (scratch section: `generated_program_sha256`) |

## 3. Bitcoin pruner (`tools/btcprune`, rust-simplicity + Bitcoin jets)

| Property | Test |
|---|---|
| prunes and runs on the bound tx; the CMR and cost are stable | ✓ `l0_gate_accept`, `repro_manifest` (cmr, cost_mwu, pruned_programs) |
| refuses to prune against another tx | ✓ `sec_prune_l0_wrong_tx_slow` |
| pruning is deterministic (same program bytes) | ✓ scratch level 0 built twice (`tests/build/scratch_l0_run{1,2}.json`), `repro_manifest` |

## 4. Engine verdicts and cost ceiling (`tools/gateexec`, the shepherd C engine path)

| Property | Test |
|---|---|
| accepts a valid proof bound to the spend; the co-signer signs | ✓ `l0_gate_accept`, `l1_policy_secret`, `l2_blind_sign` |
| refuses a flipped witness bit | ✓ `l0_gate_tampered` |
| refuses at today's 40k WU ceiling, accepts at the ZK tier (60k) | ✓ `l0_gate_ceiling` |
| refuses a program whose CMR is not the committed one | ✓ `sec_replay_l2_policy_swap`, `sec_replay_l1_cross_app` (`SIMPLICITY_ERR_CMR`) |
| native engine cartridge, same verdicts | pending: performance (`native_engine_l1`, `native_engine_l2`) |
| prover speed, rapidsnark | pending: performance (`perf_rapidsnark_l2`, `perf_*`) |

## 5. Binding

| Attack | Test |
|---|---|
| L0: same proof, redirected payment | ✓ `l0_gate_redirect`, `sec_replay_l0_other_tx` (±1 sat, extra output, split output) |
| L1: one app's proof on another app's tx or coin | ✓ `sec_replay_l1_cross_app` |
| L2: proof replayed into another session / nonce / challenge | ✓ `l2_bad_proof`, `sec_replay_l2_session_mix` (`(c2,R2)`, `(c1,R2)`, `(c2,R1)`, `(c1+1,R1)`) |
| L2: proof under policy P1 against a coin pinned to P2 | ✓ `sec_replay_l2_policy_swap`, `sec_prune_l2_policy_swap_slow` |
| L2 nested: replay into a fresh nested session | pending: nested MuSig2 (`l2n_bad_proof`) |

## 6. App hiding (level 1)

| Property | Test |
|---|---|
| two apps: identical program structure up to C, same witness size, cost, request fields | ✓ `l1_two_apps_look_alike` |
| salt and allow-list digest never appear in the co-signer's bytes (bit-level scan) | ✓ `l1_policy_secret` |

## 7. Policy enforcement

| Property | Test |
|---|---|
| cap (incl. 64-bit overflow tricks) | ✓ vectors `l1_value_over_cap`, `l1_cap_overflow`, `l2_value_over_cap`, `l2_cap_overflow`; `l1_policy_violation`, `l2_bad_proof` |
| destination | ✓ vectors `l1_wrong_destination`, `l2_wrong_destination` |
| the policy cannot be swapped (commitment, pin) | ✓ `l1_own_allow_list`, `l2_wrong_C`, `sec_replay_l2_policy_swap` |
| the policy holds across concurrent sessions | **F** `sec_ros_wellformed_queries` (see §11) |

## 8. Blindness (level 2)

| Property | Test |
|---|---|
| no m, R', s', α, β, payment key in the co-signer's view | ✓ `l2_blind_sign` (bit-level scan) |
| captaind sees m, the blind co-signer does not | pending: nested MuSig2 (`l2n_server_sees_m_cosigner_does_not`) |

## 9. Unlinkability

| Property | Test |
|---|---|
| every (session, signature) pairing is consistent | ✓ `l2_unlinkable` |
| a real distinguisher links unblinded sessions (control) and none of the blinded ones | **F** `sec_unlinkable_with_control`: `blind.linkable()` also says "unlinkable" for unblinded sessions, so `l2_unlinkable` alone is not evidence; the control supplies it |
| nested sessions; nothing shared with captaind | pending: nested MuSig2 (`l2n_unlinkable`) |

## 10. Signature validity

| Property | Test |
|---|---|
| level 0: the co-signer's BIP340 sig on accept (libsecp256k1) | ✓ `l0_gate_accept` |
| level 2: the unblinded sig verifies on the hidden tx (libsecp256k1) | ✓ `l2_blind_sign`; scratch level 2 (`libsecp256k1_verifies`) |
| a forgery is a real BIP340 signature (so the attacks are not toy) | ✓ `sec_ros_plain_blind_schnorr`, `sec_nonce_reuse_extracts_key` |
| nested aggregate signature for Bark's output key | pending: nested MuSig2 (`l2n_nested_sign`) |
| a signature accepted on regtest by a stock Ark server | pending: Ark integration (`integration_*`) |

## 11. Concurrency (ROS) and nonces

| Property | Test |
|---|---|
| plain blind Schnorr is forgeable with 256 concurrent sessions (257 sigs, the extra pays the whole coin out) | ✓ `sec_ros_plain_blind_schnorr` |
| a freely chosen c, or an honest c for a policy-violating m, has no witness | ✓ `sec_ros_free_c_no_witness` |
| the BLLOR queries are well formed, so the proof alone does not stop the attack | **F** `sec_ros_wellformed_queries` |
| one open nonce at a time blocks it | ✓ `sec_ros_sequential_cosigner` (illustration) |
| committing to (m, α, β) before R leaves one challenge per session | ✓ `sec_ros_commit_first_cosigner` (illustration, not a proof) |
| one signature per nonce; a refused proof burns the nonce | ✓ `sec_nonce_single_use` |
| why: nonce reuse leaks the key | ✓ `sec_nonce_reuse_extracts_key` |
| nonce single-use survives restarts | **F** `sec_nonce_state_not_persisted` (cosign.py restores `cosigner_r` from the user-side session file) |
| nested MuSig2: ROS/Drijvers with captaind's nonces (DESIGN §6 Q1–Q2) | pending: nested MuSig2 + cryptographer |

## 12. Setup artifacts

| Property | Test |
|---|---|
| PSE ptau files: SHA-256, and the S3 multipart ETag equals the live S3 header | ✓ `repro_manifest` |
| r1cs, wasm, VKs, generated programs, CMRs, pruned programs pinned | ✓ `repro_manifest` (`tests/expected.json`) |
| phase 2 of the dev builds is NOT reproducible (`zkey contribute` mixes in OS randomness) | ✓ documented in `tests/zkt/manifest.py`; scratch builds use `zkey beacon` instead |
| a multi-party ceremony, toxic waste (DESIGN §6 Q8) | gap (out of scope for tests) |
| Groth16 malleability / simulation extractability (DESIGN §6 Q3) | gap (for the cryptographer) |

## 13. Determinism and reproducibility

| Property | Test |
|---|---|
| inputs, transactions, C, level-0/1 public signals, seeded level-2 instances | ✓ `repro_manifest` (deterministic section) |
| everything rebuilds from source to the same hashes | ✓ `tests/reproduce.sh --scratch` → `repro_manifest` (scratch section) |
| level-2 sessions are reproducible | ✓ seeded via `tests/zkt/l2model.py` (the dev sessions s1/s2 use OS randomness; they are pinned as cached artifacts) |

## 14. Other areas (slots)

| Area | Prefix | Status |
|---|---|---|
| nested MuSig2 (Bark's `KeyAgg(KeyAgg(U,S),A)`) | `l2n_*` | pending: nested MuSig2 agent (tests present in run.py) |
| performance (prover, native engine) | `perf_*`, `native_engine_*` | pending: performance agent |
| regtest Ark integration | `integration_*` | pending: integration agent |

New areas can add `tests/suite_<area>.py` with `TESTS = {name: fn}`; `run.py` picks it up and groups it by
prefix.
