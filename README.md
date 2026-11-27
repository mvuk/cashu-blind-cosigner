# cashu-blind-cosigner

A Cashu mint whose reserve is held in a Bark wallet and guarded by a **blind
zero-knowledge co-signer** running on SimplicityOS 🌸.

- The mint's reserve rules (melt cap, velocity window, sweep to a cold vault,
  solvency floor, quote-key / operator authorisation, recovery exit) are a
  hidden policy, proven with Groth16.
- The co-signer checks the proof inside the SimplicityOS engine (a Groth16
  verifier written in Simplicity, from BlockstreamResearch `simple-groth16`)
  and signs only when it verifies.
- It signs **blind**: a blinded Schnorr challenge. It never sees the
  transaction, the amounts or the destination, and sessions are unlinkable.
- Only the Bark client side changes. The Ark server (captaind) stays stock.

Built for [Nut November 2026](https://nutnovember.org/).

## Layout

| Path | What |
|---|---|
| [`cashu-simplicityos/`](cashu-simplicityos/) | The base: a CDK mint with a Bark reserve under a SimplicityOS co-signer that *reads* the reserve program. CDK gRPC payment processor for `arkoor`, a minimal ark-cashu wallet, demos M0–M3. |
| [`simplicityos-zk/`](simplicityos-zk/) | The blind version: Groth16 gate (level 0), app-blind universal verifier (level 1), blind co-signing (level 2), and the blind Cashu reserve on real Ark VTXOs. Start at its [README](simplicityos-zk/README.md). |

Both folders were imported with `git subtree`, so their full commit history is
in this repo.

## What was built when

All of it was built in November 2026, during btc++ Seoul.

| Dates | Work | Where |
|---|---|---|
| Nov 2–4 | SimplicityOS reserve program, `arkoor` payment processor, ark-cashu wallet, demos M0–M3 on regtest; the same reserve on SaplingOS 🌱 and BithovenOS 🎼 | `cashu-simplicityos/` |
| Nov 5 | Level 0 Groth16 gate bound to bitcoin `outputs_hash`; level 1 universal policy circuit | `simplicityos-zk/` |
| Nov 6 | Level 2 blind co-signing on real Bark regtest (17/17); ZK Cashu reserve M1 24/24, CDK mint M2/M3 25/25; blind reserve melt with change on real Ark VTXOs, 4 blind co-signatures, 7/7 | `simplicityos-zk/` |
| Nov 27 | This repo: both projects together. Linux/Nix work: the whole stack builds and runs on x86_64 Linux (portable setup scripts, nix shells without host-tool breakage, rapidsnark on x86_64, a route setup script); fresh-key deployment from public sources (`deploy.sh` + top-level `flake.nix`: circuits regenerated for a new captaind and co-signer key); M1 24/24, M2/M3 25/25, Ark blind melt 7/7 re-run from a clean clone | top level, [`BUILD-LINUX.md`](BUILD-LINUX.md) |

## Results (regtest, stock captaind)

From [`simplicityos-zk/README.md`](simplicityos-zk/README.md) and its receipts:

- Level 0: 15/15, level 1: 19/19, level 2 blind: 17/17 on real Bark.
- Blind Cashu reserve, on-chain dev backend: M1 24/24; with a real
  `cdk-mintd`, M2/M3 25/25.
- On real Ark VTXOs: a 100,000 sat melt with 200,000 sat change back to the
  reserve, 4 blind co-signatures, blindness scan clean, 7/7
  (`simplicityos-zk/integration-mint/ark/receipts/`).

## Run it

Requirements: x86_64 Linux or Apple silicon, [Nix](https://nixos.org) with flakes enabled, git, network access
(GitHub, GitLab, crates.io, the PSE powers-of-tau bucket). Measured on a clean clone (x86_64 Linux, 24 cores,
62 GB RAM): `setup` took 54 min (23 of them downloading the 3.6 GB of
ptau files at ~3 MB/s; builds ~16 min; circuit setups ~17 min, two at a time) and `demo` 12 min. Disk: 24 GB in
the checkout plus ~1.3 GB of cargo cache and the nix store closure. RAM: the circuit setups run two snarkjs
processes (heap capped at 20 GB each); plan on 48 GB, or 32 GB with swap.

```
git clone https://github.com/mvuk/cashu-blind-cosigner && cd cashu-blind-cosigner
nix run .#setup    # sources at pinned revs, all binaries, npm ci, rapidsnark, ptau download (sha256-checked),
                   # a fresh regtest Ark (new captaind key A, new co-signer root K) and every circuit setup for it
nix run .#demo     # brings the stacks up, runs M1, M2/M3 (real cdk-mintd) and the Ark blind melt, prints the scores
nix run .#down     # stops everything
```

`nix run .#up` starts the stacks without running anything. The apps call `./deploy.sh setup|up|demo|down`;
every step is stamped in `.deploy/` and logged in `.deploy/logs/`, so an interrupted setup resumes where it
stopped. The proving keys are DEV setups (fixed beacon / dev entropy), regtest only. All build output, keys and
chain state stay in gitignored folders of the checkout.

## Status

Regtest only. The blind co-signing composition (a blind partial inside nested
MuSig2) has not had a cryptographer's review.

## Credits

Simplicity is by Russell O'Connor and Andrew Poelstra; `simple-groth16` is
from Blockstream Research; the SimplicityOS architecture follows Christian
Lewe's design. Cashu is by Calle. Bark and captaind are by Second.

## License

MIT (see [LICENSE](LICENSE)). Vendored code under `simplicityos-zk/vendor/` keeps its own upstream license.
