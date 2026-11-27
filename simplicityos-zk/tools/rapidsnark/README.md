# rapidsnark: the native Groth16 prover

This is iden3/rapidsnark v0.0.8 (`2921b0eb`), built from pinned sources against the flake's GMP
and cmake. On Apple silicon it uses rapidsnark's arm64 assembly for Fr and Fq.

```
nix develop -c tools/rapidsnark/build.sh                  # → tools/rapidsnark/bin/{prover,verifier}
PROVER=rapidsnark level1-universal/prove.sh cashu_melt    # opt-in; the default is still snarkjs
PROVER=rapidsnark python3 level2-blind/cosign.py s1       # opt-in in user_prove
nix develop -c python3 tests/run.py perf_rapidsnark_l2
```

- **Same inputs, same output format.** It reads the same `.zkey` and `.wtns` files and writes
  snarkjs-format `proof.json` and `public.json`. The one difference is that rapidsnark omits
  snarkjs's `"curve"` field, which `groth16_snarkjs.py` requires, so both opt-in switches add
  `"curve": "bn128"`.
- **Checked.** snarkjs verifies its proofs, the public signals are byte-identical to the snarkjs
  runs, and the unchanged pipeline accepts them: `groth16_snarkjs.py witness`, then btcprune, then
  the SimplicityOS engine, then the blind signature, which libsecp256k1 verifies.
- **Dependency on the nix store.** The binary links the nix store's `libgmp.dylib`. Rebuild it after
  a `nix-collect-garbage`.
- **Witness generation is now the bottleneck at level 2.** circom's WASM witness generator takes
  about 22 s for `blind_policy`, against about 2 s for rapidsnark. That's because the
  secp256k1/bigint `var` functions of circom-ecdsa run slowly in WASM. A prototype of circom's C++ witness
  generator, built for arm64 with rapidsnark's ffiasm Fr backend (`fr_generic.cpp` + `fr_raw_arm64.s`
  replacing circom's x86-only `fr.asm`, nlohmann json from `src/depends/json`), took 2.4 s instead of
  22.5 s. But it was compiled with circom's default simplification and emits 805,620 signals against
  the zkey's 641,437, so the circuit was built with other flags (probably `--O2`). The prototype must
  be rebuilt with matching flags before it can feed rapidsnark. Compiling the 25 MB generated `.cpp`
  takes 15–70 min on a loaded machine.
