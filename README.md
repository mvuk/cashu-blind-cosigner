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
| [DEMO-PLAN.md](DEMO-PLAN.md) | the simplest demo, milestone by milestone (M0 → M3) |
| `flake.nix` | Nix dev shell with pinned sources |

```sh
nix develop      # toolchain + bitcoind, postgres, grpcurl; pinned sources in $SHEPHERD_SRC etc.
```

Status: research and plan. Nothing runs end to end yet; M0 is next.
