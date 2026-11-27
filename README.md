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
| Nov 27 | This repo: both projects together, Nix deployment | top level |

## Results (regtest, stock captaind)

From [`simplicityos-zk/README.md`](simplicityos-zk/README.md) and its receipts:

- Level 0: 15/15, level 1: 19/19, level 2 blind: 17/17 on real Bark.
- Blind Cashu reserve, on-chain dev backend: M1 24/24; with a real
  `cdk-mintd`, M2/M3 25/25.
- On real Ark VTXOs: a 100,000 sat melt with 200,000 sat change back to the
  reserve, 4 blind co-signatures, blindness scan clean, 7/7
  (`simplicityos-zk/integration-mint/ark/receipts/`).

## Status

Regtest only. The blind co-signing composition (a blind partial inside nested
MuSig2) has not had a cryptographer's review.

## Credits

Simplicity is by Russell O'Connor and Andrew Poelstra; `simple-groth16` is
from Blockstream Research; the SimplicityOS architecture follows Christian
Lewe's design. Cashu is by Calle. Bark and captaind are by Second.

## License

MIT (see [LICENSE](LICENSE)). Vendored code under `simplicityos-zk/vendor/` keeps its own upstream license.
