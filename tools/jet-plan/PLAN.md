# A whole-Groth16 jet for the SimplicityOS engine: plan

FEASIBILITY.md §1.4 option C. This is an assessment with file-level steps. The jet's body is built
and measured (`tools/zk-engine`, module `jet`, `zkengine jetbody`). The C wiring into a libsimplicity
copy is not built, for the reasons in §6.

## 1. The jet

```
bn254_groth16_verify_1 : ((TWO^4096 × TWO^512) × (TWO^2048 × TWO^256)) ⊢ ONE        (fails unless it verifies)
                           └── vk, 576 bytes ──┘   └ proof ┘  └ input ┘
```

- **vk** (4,608 bits): `alpha G1 ‖ beta G2 ‖ gamma G2 ‖ delta G2 ‖ IC0 G1 ‖ IC1 G1`, for one public input.
  Points use the EIP-197 encoding: Fq big-endian, Fq2 as (imaginary, real), G1 64 bytes, G2 128 bytes.
  The program pins vk as one constant word (`const` 4096 + 512), so it sits in the CMR the way the
  emulated verifier's constants do now.
- **proof** (2,048 bits): `A G1 ‖ B G2 ‖ C G1`, uncompressed. Decompressing would cost a square root
  per point inside the jet.
- **input** (256 bits): the public input, which must be below r. The binding stays in Simplicity,
  unchanged: `outputs_hash` jet, one `sha256_64`, the 253-bit mask (`binding.py root_check`), about
  15k mWU. Its output feeds the jet's input.
- **Semantics:** the jet fails (`SIMPLICITY_ERR_EXEC_JET`) unless every coordinate is below p, every
  point is on the curve and in the prime-order subgroup, the input is below r, and
  `e(A,B) = e(α,β)·e(IC0 + x·IC1, γ)·e(C,δ)`. Evaluation is one 4-pair multi-Miller loop and one
  final exponentiation.
- **Total, deterministic, no environment access.** It's a core-style jet, but it's registered in the
  Bitcoin application table (see §2) so it doesn't touch core jet codes.

A more general alternative is `bn254_pairing_check_4 : (G1×G2)^4 ⊢ ONE` (6,144 bits), plus
`bn254_g1_mul` and `bn254_g1_add` (as in EIP-196/197). That covers n public inputs, PLONK/fflonk KZG
checks and so on, at the cost of more program around it. Start with the whole-Groth16 jet, because
it's the one the measurements below price.

## 2. File-level steps

**libsimplicity C** (copy of `tools/gateexec/btc/Csrc`, upstream `3f0bb69`). These `.inc` files are
generated upstream from Haskell (`Simplicity/Bitcoin/Jets.hs` → `GenPrimitive`). For a private jet,
edit them by hand and record it in PROVENANCE.

| File | Change |
|---|---|
| `bitcoin/primitiveEnumJet.inc` | add `BN254_GROTH16_VERIFY_1,` in sorted position. The enum indexes `jet_node[]`. |
| `bitcoin/primitiveEnumTy.inc`, `bitcoin/primitiveInitTy.inc` | add product types `ty_pw4Kiw512`, `ty_pw2Kiw256` and `ty_ppw4Kiw512pw2Kiw256`. `ty_w4Ki`, `ty_w2Ki`, `ty_w512` and `ty_w256` already exist. Each init line is `(*bound_var)[ty_x] = (unification_var){ .isBound = true, .bound = { .kind = PRODUCT, .arg = { &(*bound_var)[a], &(*bound_var)[b] } } };`. |
| `bitcoin/decodeBitcoinJets.inc` | a free code: Bitcoin jets use top-level groups 1–3, so add `case 4: { code = decodeUptoMaxInt; case 1: *result = BN254_GROTH16_VERIFY_1; }`. The bitstring is `1` (Bitcoin), then group 4, then 1. |
| `bitcoin/primitiveJetNode.inc` | `[BN254_GROTH16_VERIFY_1] = { .tag = JET, .jet = simplicity_bitcoin_bn254_groth16_verify_1, .cmr = {…}, .sourceIx = ty_ppw4Kiw512pw2Kiw256, .targetIx = ty_u, .cost = <§4> }`. |
| `bitcoin/bitcoinJets.h` / `bitcoinJets.c` | `bool simplicity_bitcoin_bn254_groth16_verify_1(frameItem* dst, frameItem src, const txEnv* env)`: `(void)dst; (void)env;`, then read 576 + 256 + 32 bytes with `simplicity_read8` or a `read_buffer8` loop (as `bip_0340_verify` reads its message), then `return 1 == zk_bn254_groth16_verify1(vk, proof, input);`. |
| pairing backend | **(a) prototype:** link the Rust function `zk_engine::jet::zk_bn254_groth16_verify1` (C ABI, already in `tools/zk-engine/src/lib.rs`) as a staticlib. Shepherd's host already links Rust allocator hooks into the same C (`rust_malloc`), and arkworks builds for wasm32, so the WASM build keeps working. **(b) C-only:** vendor a BN254 pairing in C, such as mcl's C API (C++ inside) or a port of geth's `bn256`. That's needed only to upstream it. |
| CMR | upstream, a jet's CMR is the CMR of its Simplicity specification. A Groth16 spec in Simplicity exists (simple-groth16's emulated verifier), but it isn't a canonical one. For a private jet, define the CMR as an axiom: `tagged_hash("Simplicity\x1fJet\x1fSimplicityOS\x1fbn254_groth16_verify_1", "")` as 8 big-endian words. Record that it's not upstream-derived. The engine id (§3) commits to it. |

**rust-simplicity** (`vendor/rust-simplicity-btcexec`, so btcprune can parse, prune and encode
programs that use it). In `src/jet/init/bitcoin.rs`, add a `Bitcoin` enum variant and a matching arm
in each table:

- `cmr`;
- `source_ty` (`TypeName` string: `"**hh*hh"` style for the product);
- `target_ty` `"1"`;
- `encode` (bits `1`, group 4, code 1, as `(value, width)`);
- the decode tree;
- `cost`;
- `Display` and `FromStr` (`"bn254_groth16_verify_1"`);
- `c_jet_ptr`, plus the extern in `src/jet/bitcoin/` (or `simplicity-sys`) for the C function.

**Generator** (`vendor/simple-groth16`): add a jet backend to `groth/groth16/` (or
`tools/groth16_snarkjs.py program --jet`):

1. `vk = const(4608, vk_raw)`, with `vk_raw` from `zk_engine::jet::vk_raw`;
2. take `proof = witness(2048)`;
3. compute `x = masked root` with `binding.root_check`'s path, but output the word instead of
   `eq256`;
4. `jet bn254_groth16_verify_1 (pair (pair vk_hi vk_lo) (pair proof x))`.

`groth16_snarkjs.py witness` then writes only the 256-byte proof, plus the C sibling if it isn't
pinned.

**shepherd-simplicityos** (other repo, not edited here):

- `simplicity-ark/src/btc.rs` compiles the patched C and links the jet backend;
- `src/btc_engine.rs` adds a second engine, `SimplicityBtcZk`, with
  `BTC_ZK_ENGINE_TAG = b"Sapio/Emulation/Evaluator/Native/v1-simplicity-btc-zk"` and a description
  that adds `+ jets: bn254_groth16_verify_1 (cmr …, cost …)`;
- add it to `plugin.toml`.

## 3. Engine id implications

- The engine id commits to the jet set (`btc_engine.rs`, `BTC_ENGINE_DESCRIPTION`), and program ids
  commit to the engine id. So the jet means a **new engine id and new program keys**.
- Existing coins stay on the old id. The old engine stays registered and its verdicts are unchanged.
- Programs that don't use the jet keep their CMRs, but under the new engine they get different
  program keys, because the id differs.
- The ceiling isn't in the id, so it can be set per engine. With the jet, a Groth16 program fits
  under today's default 40,000 WU (§4). The ZK tier (about 60k) is then needed only for the
  interpreted path.

## 4. Pricing

libsimplicity prices jets in mWU by benchmark, anchored to BIP340: `bip_0340_verify` = 49,421 mWU,
about 50 WU per signature check, as in Tapscript. Price the new jet by the time ratio to BIP340
verify on the same machine and the same build. Then add margin for the worst case: inputs that fail
late, such as a valid curve point with a bad pairing, cost the same as success; inputs that fail
early cost less.

Measured on this laptop (Apple silicon, single thread, load average about 8 from other agents):

| Operation | Time | mWU at the BIP340 rate (49,421 mWU / 20.7 µs) |
|---|---|---|
| BIP340 verify (rust-secp256k1) | 20.7 µs | 49,421 |
| jet body (decode + subgroup checks + 4-pair multi-pairing, `zkengine jetbody`) | 1.0–1.2 ms | 2.4–2.9M |
| emulated verifier, for comparison | about 35 ms | 48,958,857 (its static bound) |

libsimplicity's own `bip_0340_verify` uses its vendored secp256k1 with ECMULT window 8, so it's
slower than rust-secp256k1. Re-time both through libsimplicity's benchmark harness before freezing
the price.

**Proposed price: 3,000,000 mWU (3,000 WU).** It's about 1/12 to 1/25 of the interpreted program, and
inside the default ceiling. The interpreted static bound charges about 1.4M mWU per ms of CPU. The
BIP340 anchor charges about 2.2M mWU per ms, so pricing by the BIP340 rate is the conservative
choice.

## 5. Effort

1–2 weeks, as FEASIBILITY says:

- about 2 days for the C jet and tables plus the Rust backend link;
- about 2 days for the rust-simplicity tables and the btcprune round-trip;
- about 2 days for the generator backend;
- about 1 day for the shepherd engine registration;
- about 2 days for conformance vectors (the jet against `zk-engine` on the same vectors, using
  `tests/run.py` `native_engine_*` as the template) and benchmarks for pricing.

## 6. Why the C wiring isn't prototyped here

A jet that runs needs all four of these at once:

- the C tables;
- the rust-simplicity tables (btcprune must parse and prune the program, or gateexec gets nothing to
  run);
- a generator backend;
- a CMR convention.

That's more than the 2-hour box. The part that decides feasibility and price is the jet body's
cost, and that is built and measured. Option D (`tools/zk-engine`) already gives the same verdicts
natively, today. C is worth building only when a Groth16 check must combine with other Simplicity
conditions in one program, such as timelocks, signatures or introspection.
