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
| input binding | the hidden tx spends *this* coin | **F** `l2_other_coin_same_key`: the input digests (`shaPrevouts`, `shaAmounts`, `shaSpks`, `shaSeqs`) are free private inputs, so a proof under coin A's policy gets a signature for a tx spending any coin under the same key X (every such coin has the same script P2TR(X), so pinning `shaSpks` would not help here; the outpoint is what differs). Fixed in the nested change circuit (below) |
| tx shape | more inputs/outputs, Ark checkpoints | 1 input, 1 output here; 2 outputs (payment + change) in the change circuits below; Ark checkpoints: gap |

### Level 1 with change: `level1-universal/change/circuit/change_policy.circom` (208,866 constraints)

| Group | Property | Test / vector |
|---|---|---|
| statement | 2 outputs: `pay` to the allowed script, `change` to the home script | ✓ `l1c_ok_cashu_melt_change`, `l1c_ok_payroll_change` (root = Python model), `l1c_change_spend` (engine accepts) |
| outputs_hash | `SHA(SHA(u64be pay ‖ u64be change) ‖ SHA(SHA(spk0) ‖ SHA(spk1)))`, as libsimplicity | ✓ `l1c_amounts_not_as_claimed`, `l1c_no_change_output`, `l1c_outputs_swapped` (all `vhHi.out === sighash[0]`), `l1c_change_overflow`; the engine computes the same hash from the tx: `l1c_change_spend` |
| policy.cap | `pay ≤ cap`, 64-bit | ✓ `l1c_pay_over_cap` (`le.out === 1`), `l1c_pay_overflow`, `l1c_cap_overflow` |
| policy.destination | output 0's script is the allowed one | ✓ `l1c_wrong_destination`; engine: `l1c_change_spend` |
| change.script | output 1's script is the committed home script | ✓ `l1c_change_to_wrong_script` (assert), `l1c_own_home_script` (root mismatch: C changes); engine: `l1c_change_spend` (change redirected) |
| commitment | `C = Poseidon(cap, allowHi, allowLo, homeHi, homeLo, salt)`, pinned | ✓ `l1c_wrong_salt`, `l1c_own_home_script`; two policies' verifiers differ only in C (`l1c_change_spend`) |
| amounts | `pay + change` = the coin's value | gap by design: `outputs_hash` covers no inputs; the level-1 co-signer sees the tx (level 2 proves it) |

### Level 2 nested with change: `level2-blind/nested/change/circuit/nested_change.circom` (1,004,018 constraints)

| Group | Property | Test / vector |
|---|---|---|
| statement | 2 outputs: `pay` to the allowed key, `change` to the coin's own `P2TR(Qx)` | ✓ `l2c_ok_cashu_melt`, `l2c_ok_payroll`; end to end `l2n_change_sign` (engine, nested signature verifies on the 2-output tx, libsecp256k1) |
| sha_outputs | BIP341 over both outputs | ✓ `l2c_change_to_wrong_script` (`md.mod[i] === c[i]`); `l2n_change_sign` (m = `bip341_sighash` of the real tx) |
| change.sum | `pay + change = inValue`, 64-bit | ✓ `l2c_amounts_dont_sum` (`pay + change === inValue`), `l2c_change_overflow` |
| input binding | `sha_amounts = SHA(u64le inValue)`, `sha_scriptpubkeys = SHA(0x22 5120 Qx)`, one input | ✓ `l2c_coin_value_lie`, `l2c_other_coin`, `l2c_two_inputs` (all `md.mod[i] === c[i]`). Still free: the outpoint, sequence, locktime |
| policy | `pay ≤ cap`, destination via C | ✓ `l2c_pay_over_cap`, `l2c_wrong_destination`; `l2n_change_sign` (over-cap nc3: no witness) |
| binding | proof bound to this session's blind view | ✓ `l2n_change_sign` (nc1's proof on nc2's view refused) |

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
| L2 nested: replay into a fresh nested session | ✓ `l2n_bad_proof` (the attacker commits n1's Com, gets fresh nonces, refused) |
| L1/L2 change: the same proof on an altered 2-output tx / another session's view | ✓ `l1c_change_spend` (5 refusals per spend), `l2n_change_sign` |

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
| the policy holds across concurrent sessions | ✓ `sec_ros_wellformed_queries` (the fixed co-signer refuses the attack's 2nd nonce; see §11) |

## 8. Blindness (level 2)

| Property | Test |
|---|---|
| no m, R', s', α, β, payment key in the co-signer's view | ✓ `l2_blind_sign` (bit-level scan) |
| captaind sees m, the blind co-signer does not | pending: nested MuSig2 (`l2n_server_sees_m_cosigner_does_not`) |

## 9. Unlinkability

| Property | Test |
|---|---|
| every (session, signature) pairing is consistent (necessary, not sufficient) | ✓ `l2_unlinkable`, `sec_unlinkable_with_control` (`blind.pairing_consistent`) |
| a real distinguisher links unblinded sessions (control) and none of the blinded ones | ✓ `sec_unlinkable_with_control` (8 sessions), `l2_unlinkable` (s1, s2, with a 2-session control): `blind.naive_link` replaces `blind.linkable()`, which only checked consistency |
| nested sessions; nothing shared with captaind | pending: nested MuSig2 (`l2n_unlinkable`) |

## 10. Signature validity

| Property | Test |
|---|---|
| level 0: the co-signer's BIP340 sig on accept (libsecp256k1) | ✓ `l0_gate_accept` |
| level 2: the unblinded sig verifies on the hidden tx (libsecp256k1) | ✓ `l2_blind_sign`; scratch level 2 (`libsecp256k1_verifies`) |
| level 2 nested with change: the aggregate sig verifies on the 2-output tx | ✓ `l2n_change_sign` |
| a forgery is a real BIP340 signature (so the attacks are not toy) | ✓ `sec_ros_plain_blind_schnorr`, `sec_nonce_reuse_extracts_key` |
| nested aggregate signature for Bark's output key | pending: nested MuSig2 (`l2n_nested_sign`) |
| a signature accepted on regtest by a stock Ark server | pending: Ark integration (`integration_*`) |

## 11. Concurrency (ROS) and nonces

| Property | Test |
|---|---|
| plain blind Schnorr is forgeable with 256 concurrent sessions (257 sigs, the extra pays the whole coin out) | ✓ `sec_ros_plain_blind_schnorr` (the pre-fix concurrent co-signer, kept in the test as `ConcurrentCoSigner`) |
| a freely chosen c, or an honest c for a policy-violating m, has no witness | ✓ `sec_ros_free_c_no_witness` |
| the BLLOR queries are well formed (control: the concurrent co-signer is forged), and the fixed co-signer refuses the attack | ✓ `sec_ros_wellformed_queries` |
| one open nonce per co-signer key: flat and nested, in memory and on disk, across processes and protocols; timeout burns abandoned nonces | ✓ `sec_ros_sequential_cosigner` |
| commit-before-nonce: committing to (m, α, β) before R leaves one challenge per session (illustration); the real co-signers take Com before the nonce and refuse any other Com | ✓ `sec_ros_commit_first_cosigner` (nested: Com opened by the circuit; flat: the circuit change is in level2-blind/README) |
| one signature per nonce; a refused proof burns the nonce | ✓ `sec_nonce_single_use` |
| why: nonce reuse leaks the key | ✓ `sec_nonce_reuse_extracts_key` |
| the nonce lives only in the co-signer's store (never in the user's files); single use survives restarts; a 2nd signing request from another process is refused | ✓ `sec_nonce_state_persisted` |
| nested MuSig2: ROS/Drijvers with captaind's nonces (DESIGN §6 Q1–Q2) | pending: nested MuSig2 + cryptographer |

## 12. Setup artifacts

| Property | Test |
|---|---|
| PSE ptau files: SHA-256, and the S3 multipart ETag equals the live S3 header | ✓ `repro_manifest` |
| change circuits: r1cs, wasm, sources, beacon-phase-2 VKs (deterministic), programs, CMRs, pruned programs | ✓ `repro_manifest` (`change_*` keys) |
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
