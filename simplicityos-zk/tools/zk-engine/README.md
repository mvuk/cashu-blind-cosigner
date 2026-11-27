# zk-engine: a native Groth16-BN254 engine cartridge

FEASIBILITY.md §1.4 option D. An engine in the shape of shepherd's `engine-api/1`
(`OS-DESIGN.md` §5): `evaluate(commitment, view, witness) → accept | refuse(reason), cost`.
It judges the same statement as the interpreted Simplicity verifier at levels 1 and 2, natively,
with arkworks.

It's pure: no I/O, no keys, no clock and no randomness, and arkworks runs single-threaded without
`parallel`. The optional prepared-key cache memoises a pure function of bytes the commitment
hashes, so it can't change a verdict.

```
nix develop -c bash -c 'cd tools/zk-engine && cargo build --release'
./target/release/zkengine id
./target/release/zkengine encode  <vk.json> <C_hex> <proof.json> <out.wit>
./target/release/zkengine eval    <commitment_hex> <in.wit> <tx.json> [iters]
./target/release/zkengine vectors <vk.json> <C_hex> <proof.json> <tx.json> <other_tx.json> <other_C_hex> [iters]
./target/release/zkengine jetbody <vk.json> <proof.json> <public.json> [iters]
nix develop -c python3 tests/run.py native_engine_l1 native_engine_l2
```

## The scheme (frozen per engine id)

| | Definition |
|---|---|
| **engine id** | `tagged_hash("Sapio/Emulation/Evaluator/Native/v1-groth16-bn254", ENGINE_DESCRIPTION)`, the same construction as `EngineId::tagged`. Currently `860419e6…ea691d37` (`zkengine id`). |
| **vk bytes** | ark-serialize 0.5 **compressed** `VerifyingKey<Bn254>`: `alpha_g1(32) ‖ beta_g2(64) ‖ gamma_g2(64) ‖ delta_g2(64) ‖ u64le(n) ‖ IC_0..IC_{n-1}(32 each)`. Points are arkworks-compressed (little-endian x, flags in the top bits). With one public input, n = 2 and the key is 296 bytes. |
| **C** | the 32-byte pinned policy commitment, big-endian, exactly as `GROTH_PIN_SIBLINGS` (`policy.json:commitment_C`, `session.json:C`). |
| **commitment** | `SHA256(vk_bytes ‖ C)`. This goes in `ProgramCommitment.program` (32 bytes), with `engine` = the engine id and empty `parameters`. The program key derives from `ProgramCommitment::id()` as usual. |
| **witness** | `"G16B" 0x01 ‖ u32le(len vk) ‖ vk_bytes ‖ C ‖ proof`, where proof is ark-compressed `A(32) ‖ B(64) ‖ C(32)`. That's 465 bytes, against 18,432 bytes of Simplicity witness plus a 34 kB program. |
| **view** | the consensus-encoded transaction the co-signer builds and hands over: the real transaction at level 1, the blind view (`blind_view_tx(c, R)`) at level 2. The engine parses only what it needs (legacy or segwit), and rejects truncated input or trailing bytes as malformed. |
| **outputs_hash** | `SHA256(SHA256(value_0 u64be ‖ …) ‖ SHA256(SHA256(spk_0) ‖ …))`, as `outputValuesHash`, `outputScriptsHash` and `outputsHash` in libsimplicity `bitcoin/env.c`. Checked against `tx.json:outputs_hash` for all four artifact sets. |
| **public input** | `mask253(SHA256(outputs_hash ‖ C))`, which clears the top three bits. This is `binding.py` with depth 1: leaf 0 = outputs_hash, leaf 1 = C. Read big-endian into Fr (exact, since it's below 2^253, which is below r). |
| **accept** | `SHA256(vk ‖ C) == commitment`, the key and proof decode with on-curve and subgroup checks, the key has exactly one public input, and Groth16 verifies. Any failure is `Refuse(reason)`; malformed bytes are `EngineError::Malformed`. |
| **cost** | a fixed `COST_MWU = 3,000,000` mWU (3,000 WU) per evaluation (`StaticBound`, unit mWU). One verify is a fixed amount of work. The price is about 55 BIP340 verifies, from measured times (`tools/jet-plan/PLAN.md` §4). That's 1/16 of the interpreted verifier's 48,958,857, and under today's 40,000 WU default ceiling. |

Shepherd adapter (not written, since other repos are out of scope): `impl Engine for Groth16Bn254`.
It calls `expect_engine`, takes `program.program` as the commitment, encodes `ArkView`'s transaction
to consensus bytes, and calls `evaluate`.

## Vectors (`zkengine vectors`, used by tests `native_engine_l1` and `native_engine_l2`)

| vector | native | SimplicityOS engine on the same inputs |
|---|---|---|
| valid | accept | accept |
| other_view (L1: the output paid to another key; L2: the other session's blind view) | refuse: proof does not verify | refuse: `SIMPLICITY_ERR_EXEC_JET` |
| tampered_bits (one flipped bit) | refuse: proof does not decode | refuse: `SIMPLICITY_ERR_EXEC_JET` (a witness bit) |
| tampered_point (A + G, still decodes) | refuse: proof does not verify | (none) |
| wrong_c (honestly committed to the other app's C) | refuse: proof does not verify | refuse: the other app's program, hidden branch (`EXEC_ASSERT`) |
| wrong_c_uncommitted, wrong_vk | refuse: commitment mismatch | (none; CMR check) |

The verdicts agree on every shared vector, for both L1 apps and both L2 sessions.

## Measured (Apple silicon laptop, one thread, shared with other agents, load average about 8)

| | per evaluation |
|---|---|
| native engine, key decoded and checked every call | 1.13–1.5 ms (best of runs: 1.13) |
| native engine, prepared key cached per commitment | 0.6–0.9 ms |
| SimplicityOS engine (interpreted verifier, gateexec) | 34–35 ms |
