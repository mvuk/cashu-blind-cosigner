# cashu-simplicityos

A Cashu mint whose reserve is held in a Bark wallet and guarded by a
**SimplicityOS 🌸** co-signer. The co-signer runs a Simplicity program before
it signs any spend of the reserve, so the reserve leaves only for a valid melt.

Built from: the CDK Bark payment processor
([cashubtc/cdk-payment-processors](https://github.com/cashubtc/cdk-payment-processors)),
[shepherd](https://gitlab.com/matthewvuk/shepherd) and its plugins
([shepherd-simplicityos](https://gitlab.com/matthewvuk/shepherd-simplicityos),
[shepherd-cosigner](https://gitlab.com/matthewvuk/shepherd-cosigner),
[shepherd-bark](https://gitlab.com/matthewvuk/shepherd-bark)). Simplicity is by
Russell O'Connor and Andrew Poelstra. Cashu is by Calle.

| File | What |
|---|---|
| [FINDINGS.md](FINDINGS.md) | what the code allows today, with file:line references, and what's missing |
| [RESTRICTIONS.md](RESTRICTIONS.md) | every way to restrict the reserve, and which work today |
| [DEMOS.md](DEMOS.md) | the demos (M0 → M3), what each step shows, results, how to run |
| `overlay/` | the `cashu-reserve` SimplicityOS program and its scenario, applied to a pinned shepherd checkout |
| `overlay/.../cashu-reserve/bithoven/` | the same reserve on **BithovenOS 🎼** (Bithoven + BIP448, emulated by the co-signer): ORACLE 15/15 in both cells |
| `overlay/.../cashu-reserve/sapling/` | the same reserve on **SaplingOS 🌱** (a WASM program, every rule in it): ORACLE 15/15 in both cells |
| `processor/` | a CDK gRPC payment processor for the `arkoor` method whose wallet is the reserve |
| `ark-cashu/` | a minimal CDK wallet that mints and melts over `arkoor` |
| `scripts/` | setup, build, up, demo-all, down |
| `receipts/` | JSON receipts of the passing runs |
| `flake.nix` | Nix dev shell: Rust 1.90 + 1.98.1, bitcoind, postgres, grpc |

```sh
nix develop
scripts/setup.sh && scripts/build.sh && scripts/up.sh && scripts/demo-all.sh
```

Status (2026-11-02): M0–M3 pass on regtest, on macOS, with one co-signer and
with a 2-of-3 FROST panel. Ark only; Lightning melts are not built.
